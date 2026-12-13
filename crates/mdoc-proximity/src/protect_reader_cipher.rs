// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::derive_session_keys::{CipherKeys, derive_keys};
use crate::{
    CipherCloseReason, ProximityError, ProximityErrorReason, ReaderCipherDirection,
    ReaderCipherState,
};
use mdoc_core::EncodedProximityTranscript;
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, Ciphertext, GCM_NONCE_BYTES, GCM_TAG_BYTES, GcmNonce, HkdfInput,
    HkdfSha256Provider, MAX_CIPHERTEXT_BYTES, MAX_PLAINTEXT_BYTES, Plaintext, Sha2DigestProvider,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
const FIRST_COUNTER: u32 = 1;
const IDENTIFIER_BYTES: usize = 8;
const EMPTY_AAD: &[u8] = &[];
struct Material {
    keys: CipherKeys,
    request: Option<u32>,
    response: Option<u32>,
}
impl Drop for Material {
    fn drop(&mut self) {
        self.request.zeroize();
        self.response.zeroize();
    }
}
impl ZeroizeOnDrop for Material {}
impl Material {
    fn nonce(&mut self, direction: ReaderCipherDirection) -> Result<GcmNonce, ProximityError> {
        let next = match direction {
            ReaderCipherDirection::Request => &mut self.request,
            ReaderCipherDirection::Response => &mut self.response,
        };
        let counter =
            Zeroizing::new(next.ok_or(ProximityErrorReason::CounterExhausted(direction))?);
        if *counter == 0 {
            return Err(ProximityErrorReason::InvalidProviderOutput.into());
        }
        *next = (*counter).checked_add(1);
        // 2021 9.1.1.5 / DIS 12.2.5: eight-byte direction identifier
        // followed by the independent uint32BE message counter, starting at 1.
        let mut bytes = Zeroizing::new([0u8; GCM_NONCE_BYTES]);
        if direction == ReaderCipherDirection::Response {
            let last_identifier = IDENTIFIER_BYTES
                .checked_sub(1)
                .ok_or(ProximityErrorReason::InvalidProviderOutput)?;
            *bytes
                .get_mut(last_identifier)
                .ok_or(ProximityErrorReason::InvalidProviderOutput)? = 1;
        }
        let counter_bytes = Zeroizing::new(counter.to_be_bytes());
        bytes
            .get_mut(IDENTIFIER_BYTES..)
            .ok_or(ProximityErrorReason::InvalidProviderOutput)?
            .copy_from_slice(counter_bytes.as_slice());
        Ok(GcmNonce::from_slice(bytes.as_slice())?)
    }
}
/// Stateful reader encryption/decryption with protected keys and independent counters.
/// Supplied ECKA-DH output must come from fresh validated ephemeral keys bound to
/// this exact transcript. This cipher does not establish that prerequisite, reader/
/// holder authentication, transport state or document acceptance. It cannot be cloned,
/// reset or constructed from exported session keys. Returned plaintext stays protected.
///
/// The cipher cannot escape its actual locally encoded transcript owner:
/// ```compile_fail
/// use mdoc_core::{
///     EncodedProximityTranscript, ProximityEngagementContext, UnverifiedReaderKeyBytes,
///     encode_proximity_transcript,
/// };
/// use mdoc_crypto::{HkdfInput, HkdfSha256Provider, Sha2DigestProvider};
/// use mdoc_proximity::{ProximityError, ReaderSessionCipher};
/// fn invalid_owner<'a>(
///     context: &'a ProximityEngagementContext<'a>,
///     key: &'a UnverifiedReaderKeyBytes<'a>,
///     input: HkdfInput,
///     digest: &impl Sha2DigestProvider,
///     hkdf: &impl HkdfSha256Provider,
/// ) -> Result<ReaderSessionCipher<'a>, ProximityError> {
///     let transcript = encode_proximity_transcript::<4096>(context, key)
///         .map_err(|_| mdoc_proximity::ProximityErrorReason::InvalidProviderOutput)?;
///     ReaderSessionCipher::derive(input, &transcript, digest, hkdf)
/// }
/// ```
pub struct ReaderSessionCipher<'a> {
    transcript: &'a EncodedProximityTranscript<'a>,
    material: Option<Material>,
    closed: CipherCloseReason,
}
impl ZeroizeOnDrop for ReaderSessionCipher<'_> {}
impl<'a> ReaderSessionCipher<'a> {
    /// Consume protected raw agreement material and derive both suite 1 keys.
    /// Invalid-input/provider failures destroy any partially derived key material.
    /// # Errors
    /// Returns fixed suite/representation or shared digest/KDF reasons.
    pub fn derive(
        input: HkdfInput,
        transcript: &'a EncodedProximityTranscript<'a>,
        digest: &impl Sha2DigestProvider,
        hkdf: &impl HkdfSha256Provider,
    ) -> Result<Self, ProximityError> {
        let keys = derive_keys(input, transcript, digest, hkdf)?;
        Ok(Self {
            transcript,
            material: Some(Material {
                keys,
                request: Some(FIRST_COUNTER),
                response: Some(FIRST_COUNTER),
            }),
            closed: CipherCloseReason::Interrupted,
        })
    }
    /// Borrow the actual transcript object used for salt and local acquisition binding.
    #[must_use]
    pub const fn transcript(&self) -> &'a EncodedProximityTranscript<'a> {
        self.transcript
    }
    /// Return direction availability or the retained terminal reason, never key/counter data.
    #[must_use]
    pub const fn state(&self) -> ReaderCipherState {
        match &self.material {
            None => ReaderCipherState::Closed(self.closed),
            Some(material) => match (material.request, material.response) {
                (Some(_), Some(_)) => ReaderCipherState::Ready,
                (None, Some(_)) => ReaderCipherState::RequestsExhausted,
                (Some(_), None) => ReaderCipherState::ResponsesExhausted,
                (None, None) => ReaderCipherState::Closed(CipherCloseReason::CounterExhausted),
            },
        }
    }
    /// Destroy both keys on cancellation/termination. Repeated closure preserves its cause.
    pub fn close(&mut self) {
        if self.material.take().is_some() {
            self.closed = CipherCloseReason::LocalTermination;
        }
    }
    /// Encrypt opaque request bytes with SKReader, its next nonce and empty AAD.
    /// A failed/interrupted attempt closes the cipher; callers cannot retry its nonce.
    /// # Errors
    /// Returns closed/exhausted/input, encryption or provider-contract reasons.
    pub fn encrypt_request(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        plaintext: &[u8],
    ) -> Result<Ciphertext, ProximityError> {
        let mut material = self.begin()?;
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            self.closed = CipherCloseReason::InvalidMessage;
            return Err(ProximityErrorReason::MessageTooLarge.into());
        }
        let expected = plaintext
            .len()
            .checked_add(GCM_TAG_BYTES)
            .ok_or(ProximityErrorReason::InvalidProviderOutput)?;
        let nonce = material
            .nonce(ReaderCipherDirection::Request)
            .map_err(|error| self.nonce_error(error))?;
        let output = provider
            .encrypt(&material.keys.reader, &nonce, EMPTY_AAD, plaintext)
            .map_err(|error| {
                self.closed = CipherCloseReason::CryptoFailure;
                ProximityError::from(error)
            })?;
        if output.len() != expected {
            self.closed = CipherCloseReason::ProviderContract;
            return Err(ProximityErrorReason::InvalidProviderOutput.into());
        }
        self.restore(material);
        Ok(output)
    }
    /// Authenticate a response before returning any plaintext, using SKDevice and
    /// only its next counter. Tamper, replay and out-of-order inputs close the cipher.
    /// # Errors
    /// Returns closed/exhausted/input, authentication or provider-contract reasons.
    pub fn decrypt_response(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        ciphertext: &[u8],
    ) -> Result<Plaintext, ProximityError> {
        let mut material = self.begin()?;
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            self.closed = CipherCloseReason::InvalidMessage;
            return Err(ProximityErrorReason::MessageTooLarge.into());
        }
        let Some(expected) = ciphertext.len().checked_sub(GCM_TAG_BYTES) else {
            self.closed = CipherCloseReason::InvalidMessage;
            return Err(ProximityErrorReason::TruncatedCiphertext.into());
        };
        let nonce = material
            .nonce(ReaderCipherDirection::Response)
            .map_err(|error| self.nonce_error(error))?;
        let output = provider
            .decrypt(&material.keys.device, &nonce, EMPTY_AAD, ciphertext)
            .map_err(|error| {
                self.closed = CipherCloseReason::CryptoFailure;
                ProximityError::from(error)
            })?;
        if output.len() != expected {
            self.closed = CipherCloseReason::ProviderContract;
            return Err(ProximityErrorReason::InvalidProviderOutput.into());
        }
        self.restore(material);
        Ok(output)
    }
    fn begin(&mut self) -> Result<Material, ProximityError> {
        let material = self.material.take().ok_or(ProximityErrorReason::Closed)?;
        // The local material owner clears keys/counters if a provider unwinds.
        // No catch/unwind or foreign-boundary behavior is implemented here.
        self.closed = CipherCloseReason::Interrupted;
        Ok(material)
    }
    fn nonce_error(&mut self, error: ProximityError) -> ProximityError {
        self.closed = match error.reason() {
            ProximityErrorReason::CounterExhausted(_) => CipherCloseReason::CounterExhausted,
            ProximityErrorReason::InvalidProviderOutput => CipherCloseReason::ProviderContract,
            _ => CipherCloseReason::CryptoFailure,
        };
        error
    }
    fn restore(&mut self, material: Material) {
        if material.request.is_none() && material.response.is_none() {
            self.closed = CipherCloseReason::CounterExhausted;
        } else {
            self.material = Some(material);
        }
    }
}
impl core::fmt::Debug for ReaderSessionCipher<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReaderSessionCipher(REDACTED)")
    }
}
// Repository unit tests need private items; the published package omits tests.
#[cfg(test)]
#[path = "../tests/test_counter_tests.rs"]
mod counter_tests;
