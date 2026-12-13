// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent synthetic ISO suite 1 KDF/AEAD answers and reader-only directions.
mod support;
use core::cell::Cell;
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::{CryptoError, HkdfInput, HkdfSha256Provider, ReallyMeCrypto, SecretBytes};
use mdoc_proximity::{
    CipherCloseReason, ProximityErrorReason, ReaderCipherState, ReaderSessionCipher,
};
use secrecy::ExposeSecret;
use support::{TestError, input, with_transcript};
static_assertions::assert_impl_all!(ReaderSessionCipher<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(ReaderSessionCipher<'static>:Clone,Copy,core::fmt::Display);
#[test]
fn fixed_known_answers_match_both_directions_and_independent_counters() -> Result<(), TestError> {
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        with_transcript(profile, |transcript| {
            let mut cipher = ReaderSessionCipher::derive(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
            )?;
            assert!(core::ptr::eq(cipher.transcript(), transcript));
            assert_eq!(
                cipher
                    .encrypt_request(&ReallyMeCrypto, b"reader-request-1")?
                    .as_slice(),
                support::READER1
            );
            assert_eq!(
                cipher
                    .decrypt_response(&ReallyMeCrypto, support::DEVICE1)?
                    .as_slice(),
                b"device-response-1"
            );
            assert_eq!(
                cipher
                    .decrypt_response(&ReallyMeCrypto, support::DEVICE2)?
                    .as_slice(),
                b"device-response-2"
            );
            assert_eq!(
                cipher
                    .encrypt_request(&ReallyMeCrypto, b"reader-request-2")?
                    .as_slice(),
                support::READER2
            );
            assert_eq!(cipher.state(), ReaderCipherState::Ready);
            assert_eq!(format!("{cipher:?}"), "ReaderSessionCipher(REDACTED)");
            cipher.close();
            assert_eq!(
                cipher.state(),
                ReaderCipherState::Closed(CipherCloseReason::LocalTermination)
            );
            Ok(())
        })?;
    }
    Ok(())
}
struct ContextHkdf(Cell<u32>);
impl HkdfSha256Provider for ContextHkdf {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        input: &HkdfInput,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        assert_eq!(N, 32);
        assert_eq!(input.expose_secret(), support::IKM);
        assert_eq!(salt, Some(support::SALT));
        assert_eq!(
            info,
            if self.0.get() == 0 {
                b"SKReader"
            } else {
                b"SKDevice"
            }
        );
        self.0.set(
            self.0
                .get()
                .checked_add(1)
                .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?,
        );
        ReallyMeCrypto.derive_hkdf_sha256(input, salt, info)
    }
}
#[test]
fn full_wrapped_transcript_hash_and_exact_info_labels_reach_shared_hkdf() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let hkdf = ContextHkdf(Cell::new(0));
        let cipher = ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &hkdf)?;
        assert_eq!(hkdf.0.get(), 2);
        assert_eq!(cipher.state(), ReaderCipherState::Ready);
        Ok(())
    })
}
#[test]
fn empty_request_still_has_a_full_authentication_tag() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let mut cipher =
            ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &ReallyMeCrypto)?;
        assert_eq!(
            cipher.encrypt_request(&ReallyMeCrypto, &[])?.as_slice(),
            hex_literal::hex!("98759eafd6d9b29e5520387e577e7c90")
        );
        Ok(())
    })
}
#[test]
fn tamper_replay_out_of_order_and_wrong_direction_never_expose_plaintext() -> Result<(), TestError>
{
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let mut changed = zeroize::Zeroizing::new(support::DEVICE1.to_vec());
        if let Some(last) = changed.last_mut() {
            *last ^= 1;
        }
        for (bytes, replay) in [
            (changed.as_slice(), false),
            (support::DEVICE2, false),
            (support::READER1, false),
            (support::DEVICE1, true),
        ] {
            let mut cipher = ReaderSessionCipher::derive(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
            )?;
            if replay {
                assert_eq!(
                    cipher.decrypt_response(&ReallyMeCrypto, bytes)?.as_slice(),
                    b"device-response-1"
                );
            }
            assert!(matches!(
                cipher
                    .decrypt_response(&ReallyMeCrypto, bytes)
                    .err()
                    .map(|error| error.reason()),
                Some(ProximityErrorReason::Crypto(_))
            ));
            assert_eq!(
                cipher.state(),
                ReaderCipherState::Closed(CipherCloseReason::CryptoFailure)
            );
            cipher.close();
            assert_eq!(
                cipher.state(),
                ReaderCipherState::Closed(CipherCloseReason::CryptoFailure)
            );
            assert_eq!(
                cipher
                    .encrypt_request(&ReallyMeCrypto, b"later")
                    .err()
                    .map(|error| error.reason()),
                Some(ProximityErrorReason::Closed)
            );
            assert_eq!(
                cipher
                    .decrypt_response(&ReallyMeCrypto, support::DEVICE1)
                    .err()
                    .map(|error| error.reason()),
                Some(ProximityErrorReason::Closed)
            );
        }
        Ok(())
    })
}
#[test]
fn raw_agreement_representation_sizes_are_checked_without_blanket_zero_rejection()
-> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        for length in [32, 40, 48, 56, 64, 66] {
            let bytes = zeroize::Zeroizing::new(vec![0; length]);
            let cipher = ReaderSessionCipher::derive(
                HkdfInput::from_slice(&bytes)?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
            )?;
            assert_eq!(cipher.state(), ReaderCipherState::Ready);
        }
        for length in [1, 31, 33, 39, 41, 47, 49, 55, 57, 63, 65, 67] {
            let bytes = zeroize::Zeroizing::new(vec![0; length]);
            assert_eq!(
                ReaderSessionCipher::derive(
                    HkdfInput::from_slice(&bytes)?,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto
                )
                .err()
                .map(|error| error.reason()),
                Some(ProximityErrorReason::InvalidAgreementLength)
            );
        }
        Ok(())
    })
}
#[test]
fn wider_received_reader_wrapper_changes_derived_ciphertext_without_normalization()
-> Result<(), TestError> {
    let raw = include_bytes!("../../../fuzz/seeds/session_setup/public-raw");
    let mut wide = zeroize::Zeroizing::new(Vec::new());
    wide.extend_from_slice(raw.get(..106).ok_or(mdoc_core::ReaderError::from(
        mdoc_core::ErrorReason::InvalidByteRange,
    ))?);
    wide.extend_from_slice(b"\xd9\x00\x18");
    wide.extend_from_slice(raw.get(108..).ok_or(mdoc_core::ReaderError::from(
        mdoc_core::ErrorReason::InvalidByteRange,
    ))?);
    support::with_raw(
        IsoEncodingProfile::Iso2021,
        &wide,
        mdoc_core::ProximityHandoverMethod::Qr,
        |transcript| {
            let mut cipher = ReaderSessionCipher::derive(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
            )?;
            assert_eq!(
                cipher
                    .encrypt_request(&ReallyMeCrypto, b"reader-request-1")?
                    .as_slice(),
                hex_literal::hex!(
                    "44878ace68df5263607dd2c20df1a21a841e6a4ac051b79882179b1cb8a4da8b"
                )
            );
            Ok(())
        },
    )
}
#[test]
fn qr_static_and_negotiated_contexts_are_usable_with_both_encoding_targets() -> Result<(), TestError>
{
    use mdoc_core::ProximityHandoverMethod as Method;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        for (method, raw) in [
            (
                Method::Qr,
                include_bytes!("../../../fuzz/seeds/session_setup/raw-qr").as_slice(),
            ),
            (
                Method::NfcStatic,
                include_bytes!("../../../fuzz/seeds/session_setup/raw-static").as_slice(),
            ),
            (
                Method::NfcNegotiated,
                include_bytes!("../../../fuzz/seeds/session_setup/raw-negotiated").as_slice(),
            ),
        ] {
            support::with_raw(profile, raw, method, |transcript| {
                let mut cipher = ReaderSessionCipher::derive(
                    input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                )?;
                let output = cipher.encrypt_request(&ReallyMeCrypto, b"synthetic request")?;
                assert_eq!(output.len(), 33);
                assert!(core::ptr::eq(cipher.transcript(), transcript));
                Ok(())
            })?;
        }
    }
    Ok(())
}
#[test]
fn unrecognized_advertised_suite_never_invokes_key_derivation() -> Result<(), TestError> {
    use codec_cbor::general::{
        LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode, frame_exact,
    };
    use mdoc_core::{
        HandoverCapture, ProximityHandoverMethod, UnverifiedDeviceEngagement,
        UnverifiedProximityTranscript, encode_proximity_transcript, match_proximity_engagement,
    };
    let profile = IsoEncodingProfile::Iso2021;
    let original = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        profile,
    )?;
    let root = original.engagement();
    let key = frame_exact(
        root.security().e_device_key_bytes().as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let methods = frame_exact(
        root.retrieval_methods()
            .ok_or(mdoc_core::ReaderError::from(
                mdoc_core::ErrorReason::InvalidByteRange,
            ))?
            .as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let security = [ValueRef::Unsigned(2), ValueRef::Received(&key)];
    let fields = [
        MapEntry::new(ValueRef::Unsigned(0), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Unsigned(1), ValueRef::Array(&security)),
        MapEntry::new(ValueRef::Unsigned(2), ValueRef::Received(&methods)),
    ];
    let encoded = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    let root = UnverifiedDeviceEngagement::parse::<4096>(encoded.as_bytes(), profile)?;
    let capture = HandoverCapture::qr();
    let handover = capture.encode::<16>()?;
    let handover = handover.view(profile)?;
    let context = match_proximity_engagement(&root, &capture, &handover)?;
    let transcript = encode_proximity_transcript::<4096>(&context, original.reader_key())?;
    let hkdf = ContextHkdf(Cell::new(0));
    assert_eq!(
        ReaderSessionCipher::derive(input()?, &transcript, &ReallyMeCrypto, &hkdf)
            .err()
            .map(|error| error.reason()),
        Some(ProximityErrorReason::UnsupportedCipherSuite)
    );
    assert_eq!(hkdf.0.get(), 0);
    Ok(())
}
