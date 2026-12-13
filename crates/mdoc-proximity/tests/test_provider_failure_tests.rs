// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Malformed/provider failures destroy cipher material before another operation.
mod support;
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, Ciphertext, CryptoError, CryptoErrorReason, DigestAlgorithm,
    DigestValue, GcmNonce, HkdfInput, HkdfSha256Provider, Plaintext, ReallyMeCrypto, SecretBytes,
    Sha2DigestProvider,
};
use mdoc_proximity::{
    CipherCloseReason, ProximityErrorReason, ReaderCipherState, ReaderSessionCipher,
};
use support::{TestError, input, with_transcript};
struct WrongLength;
impl Aes256GcmProvider for WrongLength {
    type Key = Aes256Key;
    fn encrypt(
        &self,
        _: &Self::Key,
        _: &GcmNonce,
        _: &[u8],
        _: &[u8],
    ) -> Result<Ciphertext, CryptoError> {
        Ciphertext::copy_from_slice(&[]).map_err(|_| CryptoErrorReason::AllocationFailed.into())
    }
    fn decrypt(
        &self,
        _: &Self::Key,
        _: &GcmNonce,
        _: &[u8],
        _: &[u8],
    ) -> Result<Plaintext, CryptoError> {
        Plaintext::copy_from_slice(&[0; 100])
            .map_err(|_| CryptoErrorReason::AllocationFailed.into())
    }
}
struct FailedProvider;
impl Aes256GcmProvider for FailedProvider {
    type Key = Aes256Key;
    fn encrypt(
        &self,
        _: &Self::Key,
        _: &GcmNonce,
        _: &[u8],
        _: &[u8],
    ) -> Result<Ciphertext, CryptoError> {
        Err(CryptoErrorReason::EncryptionFailed.into())
    }
    fn decrypt(
        &self,
        _: &Self::Key,
        _: &GcmNonce,
        _: &[u8],
        _: &[u8],
    ) -> Result<Plaintext, CryptoError> {
        Err(CryptoErrorReason::AuthenticationFailed.into())
    }
}
#[test]
fn failed_or_impossible_aead_outputs_close_both_directions() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        for response in [false, true] {
            let mut cipher = ReaderSessionCipher::derive(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
            )?;
            let error = if response {
                cipher
                    .decrypt_response(&WrongLength, support::DEVICE1)
                    .err()
            } else {
                cipher.encrypt_request(&WrongLength, b"request").err()
            };
            assert_eq!(
                error.map(|error| error.reason()),
                Some(ProximityErrorReason::InvalidProviderOutput)
            );
            assert_eq!(
                cipher.state(),
                ReaderCipherState::Closed(CipherCloseReason::ProviderContract)
            );
            assert_eq!(
                cipher
                    .encrypt_request(&ReallyMeCrypto, b"retry")
                    .err()
                    .map(|error| error.reason()),
                Some(ProximityErrorReason::Closed)
            );
            let mut cipher = ReaderSessionCipher::derive(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
            )?;
            let error = if response {
                cipher
                    .decrypt_response(&FailedProvider, support::DEVICE1)
                    .err()
            } else {
                cipher.encrypt_request(&FailedProvider, b"request").err()
            };
            assert!(matches!(
                error.map(|error| error.reason()),
                Some(ProximityErrorReason::Crypto(_))
            ));
            assert_eq!(
                cipher.state(),
                ReaderCipherState::Closed(CipherCloseReason::CryptoFailure)
            );
        }
        Ok(())
    })
}
#[test]
fn truncated_and_oversized_input_end_the_cipher_without_a_nonce_retry() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        for length in 0..16 {
            let mut cipher = ReaderSessionCipher::derive(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
            )?;
            assert_eq!(
                cipher
                    .decrypt_response(&ReallyMeCrypto, &support::DEVICE1[..length])
                    .err()
                    .map(|error| error.reason()),
                Some(ProximityErrorReason::TruncatedCiphertext)
            );
            assert_eq!(
                cipher.state(),
                ReaderCipherState::Closed(CipherCloseReason::InvalidMessage)
            );
        }
        let oversized =
            zeroize::Zeroizing::new(vec![
                0;
                mdoc_crypto::MAX_CIPHERTEXT_BYTES
                    .checked_add(1)
                    .ok_or(CryptoErrorReason::LengthOverflow)?
            ]);
        let mut cipher =
            ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &ReallyMeCrypto)?;
        assert_eq!(
            cipher
                .decrypt_response(&ReallyMeCrypto, &oversized)
                .err()
                .map(|error| error.reason()),
            Some(ProximityErrorReason::MessageTooLarge)
        );
        let mut cipher =
            ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &ReallyMeCrypto)?;
        assert_eq!(
            cipher
                .encrypt_request(&ReallyMeCrypto, &oversized)
                .err()
                .map(|error| error.reason()),
            Some(ProximityErrorReason::MessageTooLarge)
        );
        Ok(())
    })
}
struct WrongDigest;
impl Sha2DigestProvider for WrongDigest {
    fn digest(&self, _: DigestAlgorithm, _: &[u8]) -> Result<DigestValue, CryptoError> {
        DigestValue::from_slice(DigestAlgorithm::Sha384, &[0; 48])
    }
    fn verify_digest(
        &self,
        _: DigestAlgorithm,
        _: &[u8],
        _: &DigestValue,
    ) -> Result<(), CryptoError> {
        Err(CryptoErrorReason::DigestFailed.into())
    }
}
struct FailedHkdf(core::cell::Cell<u32>);
impl HkdfSha256Provider for FailedHkdf {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        input: &HkdfInput,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        if self.0.get() == 0 {
            return Err(CryptoErrorReason::KeyDerivationFailed.into());
        }
        self.0.set(
            self.0
                .get()
                .checked_sub(1)
                .ok_or(CryptoErrorReason::InvalidProviderOutput)?,
        );
        ReallyMeCrypto.derive_hkdf_sha256(input, salt, info)
    }
}
#[test]
fn wrong_digest_and_each_kdf_failure_never_create_a_usable_cipher() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        assert_eq!(
            ReaderSessionCipher::derive(input()?, transcript, &WrongDigest, &ReallyMeCrypto)
                .err()
                .map(|error| error.reason()),
            Some(ProximityErrorReason::InvalidProviderOutput)
        );
        for call in [0, 1] {
            assert!(matches!(
                ReaderSessionCipher::derive(
                    input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &FailedHkdf(core::cell::Cell::new(call))
                )
                .err()
                .map(|error| error.reason()),
                Some(ProximityErrorReason::Crypto(_))
            ));
        }
        Ok(())
    })
}
struct InterruptedProvider;
#[allow(
    clippy::panic,
    reason = "test-only provider unwind verifies material cannot remain usable after interruption"
)]
impl Aes256GcmProvider for InterruptedProvider {
    type Key = Aes256Key;
    fn encrypt(
        &self,
        _: &Self::Key,
        _: &GcmNonce,
        _: &[u8],
        _: &[u8],
    ) -> Result<Ciphertext, CryptoError> {
        panic!("synthetic provider interruption")
    }
    fn decrypt(
        &self,
        _: &Self::Key,
        _: &GcmNonce,
        _: &[u8],
        _: &[u8],
    ) -> Result<Plaintext, CryptoError> {
        panic!("synthetic provider interruption")
    }
}
#[test]
fn provider_unwind_cannot_restore_or_retry_a_reserved_nonce() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        for response in [false, true] {
            let mut cipher = ReaderSessionCipher::derive(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
            )?;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if response {
                    cipher
                        .decrypt_response(&InterruptedProvider, support::DEVICE1)
                        .map(|_| ())
                } else {
                    cipher
                        .encrypt_request(&InterruptedProvider, b"request")
                        .map(|_| ())
                }
            }));
            assert!(result.is_err());
            assert_eq!(
                cipher.state(),
                ReaderCipherState::Closed(CipherCloseReason::Interrupted)
            );
            assert_eq!(
                cipher
                    .encrypt_request(&ReallyMeCrypto, b"retry")
                    .err()
                    .map(|error| error.reason()),
                Some(ProximityErrorReason::Closed)
            );
        }
        Ok(())
    })
}
#[test]
fn exact_message_caps_accept_the_full_plaintext_and_complete_tag() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let plaintext = zeroize::Zeroizing::new(vec![0; mdoc_crypto::MAX_PLAINTEXT_BYTES]);
        let mut cipher =
            ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &ReallyMeCrypto)?;
        assert_eq!(
            cipher.encrypt_request(&ReallyMeCrypto, &plaintext)?.len(),
            mdoc_crypto::MAX_CIPHERTEXT_BYTES
        );
        let device = Aes256Key::from_slice(&hex_literal::hex!(
            "1905474e93e35b7e80a94220dbdc4d6181c3e7fbde02ec94bd2d6698f7a73c82"
        ))?;
        let nonce = GcmNonce::from_slice(&hex_literal::hex!("000000000000000100000001"))?;
        let ciphertext = ReallyMeCrypto.encrypt(&device, &nonce, &[], &plaintext)?;
        assert_eq!(
            cipher
                .decrypt_response(&ReallyMeCrypto, ciphertext.as_slice())?
                .as_slice(),
            plaintext.as_slice()
        );
        Ok(())
    })
}
