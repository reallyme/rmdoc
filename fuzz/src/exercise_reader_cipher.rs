// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    HandoverCapture, IsoEncodingProfile, ProximityHandoverMethod, UnverifiedProximityTranscript,
    encode_proximity_transcript, match_proximity_engagement,
};
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, Ciphertext, CryptoError, CryptoErrorReason, GcmNonce, HkdfInput,
    Plaintext, ReallyMeCrypto,
};
use mdoc_proximity::{
    CipherCloseReason, ProximityError, ProximityErrorReason, ReaderCipherState, ReaderSessionCipher,
};
use zeroize::Zeroizing;
const MAX_PROGRAM_STEPS: usize = 64;
const INPUT:&[u8]=b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";
// Independent synthetic known answers for the fixed retained transcript/input.
const READER_KEY:&[u8]=b"\x6f\xd5\xa9\x7b\xf2\x62\x0d\x42\xee\xef\x72\x01\x9a\xcc\xd0\x43\xb8\xa6\x87\x76\x97\xdd\x94\x28\xfa\xb8\xdc\xbe\x38\x3c\x4a\xb7";
const DEVICE_KEY:&[u8]=b"\x19\x05\x47\x4e\x93\xe3\x5b\x7e\x80\xa9\x42\x20\xdb\xdc\x4d\x61\x81\xc3\xe7\xfb\xde\x02\xec\x94\xbd\x2d\x66\x98\xf7\xa7\x3c\x82";
fn primitive(_: impl core::fmt::Debug) -> InvariantError {
    InvariantReason::ProviderFailure.into()
}
fn nonce(device: bool, counter: u32) -> Result<GcmNonce, InvariantError> {
    let mut bytes = Zeroizing::new([0; 12]);
    if device {
        *bytes.get_mut(7).ok_or(InvariantReason::ByteLimit)? = 1;
    }
    bytes
        .get_mut(8..)
        .ok_or(InvariantReason::ByteLimit)?
        .copy_from_slice(&counter.to_be_bytes());
    GcmNonce::from_slice(bytes.as_slice()).map_err(primitive)
}
fn failed(
    result: Result<Plaintext, ProximityError>,
    cipher: &ReaderSessionCipher<'_>,
    reason: CipherCloseReason,
) -> Result<(), InvariantError> {
    if result.is_ok() || cipher.state() != ReaderCipherState::Closed(reason) {
        return Err(InvariantReason::ProviderFailure.into());
    }
    Ok(())
}
struct Fault(bool);
impl Aes256GcmProvider for Fault {
    type Key = Aes256Key;
    fn encrypt(
        &self,
        _: &Self::Key,
        _: &GcmNonce,
        _: &[u8],
        _: &[u8],
    ) -> Result<Ciphertext, CryptoError> {
        if self.0 {
            Ciphertext::copy_from_slice(&[]).map_err(|_| CryptoErrorReason::AllocationFailed.into())
        } else {
            Err(CryptoErrorReason::EncryptionFailed.into())
        }
    }
    fn decrypt(
        &self,
        _: &Self::Key,
        _: &GcmNonce,
        _: &[u8],
        _: &[u8],
    ) -> Result<Plaintext, CryptoError> {
        if self.0 {
            Plaintext::copy_from_slice(&[0; 100])
                .map_err(|_| CryptoErrorReason::AllocationFailed.into())
        } else {
            Err(CryptoErrorReason::AuthenticationFailed.into())
        }
    }
}
/// Execute at most 64 synthetic cipher operations with independent expected keys/counters.
/// Program bytes select encrypt, receive, tamper, replay, ordering, close, truncation
/// and provider-failure operations. This proves no key freshness or holder identity.
/// # Errors
/// Returns fixed ciphertext/plaintext, counter-lifecycle or provider-contract invariants.
pub fn exercise_reader_cipher(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let profile = IsoEncodingProfile::Iso2021;
    let raw = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        profile,
    )
    .map_err(primitive)?;
    let capture = HandoverCapture::qr();
    let handover = capture.encode::<16>().map_err(primitive)?;
    let handover = handover.view(profile).map_err(primitive)?;
    let context =
        match_proximity_engagement(raw.engagement(), &capture, &handover).map_err(primitive)?;
    let transcript =
        encode_proximity_transcript::<4096>(&context, raw.reader_key()).map_err(primitive)?;
    if transcript.as_encoded() != include_bytes!("../../fuzz/seeds/session_setup/public-wrapped") {
        return Err(InvariantReason::BytePreservation.into());
    }
    let mut cipher = ReaderSessionCipher::derive(
        HkdfInput::from_slice(INPUT).map_err(primitive)?,
        &transcript,
        &ReallyMeCrypto,
        &ReallyMeCrypto,
    )
    .map_err(primitive)?;
    let reader = Aes256Key::from_slice(READER_KEY).map_err(primitive)?;
    let device = Aes256Key::from_slice(DEVICE_KEY).map_err(primitive)?;
    let (mut request, mut response) = (1u32, 1u32);
    let mut last_response: Option<Ciphertext> = None;
    for opcode in input.iter().take(MAX_PROGRAM_STEPS) {
        if matches!(cipher.state(), ReaderCipherState::Closed(_)) {
            if cipher
                .encrypt_request(&ReallyMeCrypto, b"request")
                .err()
                .map(|error| error.reason())
                != Some(ProximityErrorReason::Closed)
                || cipher
                    .decrypt_response(&ReallyMeCrypto, &[])
                    .err()
                    .map(|error| error.reason())
                    != Some(ProximityErrorReason::Closed)
            {
                return Err(InvariantReason::ProviderFailure.into());
            }
            continue;
        }
        match opcode % 10 {
            0 => {
                let expected = ReallyMeCrypto
                    .encrypt(&reader, &nonce(false, request)?, &[], b"request")
                    .map_err(primitive)?;
                let actual = cipher
                    .encrypt_request(&ReallyMeCrypto, b"request")
                    .map_err(primitive)?;
                if expected.as_slice() != actual.as_slice() {
                    return Err(InvariantReason::BytePreservation.into());
                }
                request = request.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
            }
            1 => {
                let expected = ReallyMeCrypto
                    .encrypt(&device, &nonce(true, response)?, &[], b"response")
                    .map_err(primitive)?;
                if cipher
                    .decrypt_response(&ReallyMeCrypto, expected.as_slice())
                    .map_err(primitive)?
                    .as_slice()
                    != b"response"
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
                response = response.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
                last_response = Some(expected);
            }
            2 => {
                let expected = ReallyMeCrypto
                    .encrypt(&device, &nonce(true, response)?, &[], b"response")
                    .map_err(primitive)?;
                let mut changed = Zeroizing::new(expected.as_slice().to_vec());
                *changed.last_mut().ok_or(InvariantReason::ByteLimit)? ^= 1;
                let result = cipher.decrypt_response(&ReallyMeCrypto, &changed);
                failed(result, &cipher, CipherCloseReason::CryptoFailure)?;
            }
            3 => {
                if last_response.is_none() {
                    let expected = ReallyMeCrypto
                        .encrypt(&device, &nonce(true, response)?, &[], b"response")
                        .map_err(primitive)?;
                    cipher
                        .decrypt_response(&ReallyMeCrypto, expected.as_slice())
                        .map_err(primitive)?;
                    response = response.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
                    last_response = Some(expected);
                }
                let result = cipher.decrypt_response(
                    &ReallyMeCrypto,
                    last_response
                        .as_ref()
                        .ok_or(InvariantReason::InvalidSchema)?
                        .as_slice(),
                );
                failed(result, &cipher, CipherCloseReason::CryptoFailure)?;
            }
            4 => {
                let next = response.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
                let expected = ReallyMeCrypto
                    .encrypt(&device, &nonce(true, next)?, &[], b"response")
                    .map_err(primitive)?;
                let result = cipher.decrypt_response(&ReallyMeCrypto, expected.as_slice());
                failed(result, &cipher, CipherCloseReason::CryptoFailure)?;
            }
            5 => {
                cipher.close();
                if cipher.state() != ReaderCipherState::Closed(CipherCloseReason::LocalTermination)
                {
                    return Err(InvariantReason::ProviderFailure.into());
                }
            }
            6 => {
                let result = cipher.decrypt_response(&ReallyMeCrypto, &[]);
                failed(result, &cipher, CipherCloseReason::InvalidMessage)?;
            }
            7 => {
                if cipher.encrypt_request(&Fault(false), b"request").is_ok()
                    || cipher.state() != ReaderCipherState::Closed(CipherCloseReason::CryptoFailure)
                {
                    return Err(InvariantReason::ProviderFailure.into());
                }
            }
            8 => {
                let expected = ReallyMeCrypto
                    .encrypt(&device, &nonce(true, response)?, &[], b"response")
                    .map_err(primitive)?;
                let result = cipher.decrypt_response(&Fault(true), expected.as_slice());
                failed(result, &cipher, CipherCloseReason::ProviderContract)?;
            }
            _ => {
                let expected = ReallyMeCrypto
                    .encrypt(&reader, &nonce(false, request)?, &[], b"request")
                    .map_err(primitive)?;
                let result = cipher.decrypt_response(&ReallyMeCrypto, expected.as_slice());
                failed(result, &cipher, CipherCloseReason::CryptoFailure)?;
            }
        }
        if !core::ptr::eq(cipher.transcript(), &transcript) {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    Ok(())
}
