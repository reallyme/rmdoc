// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent expected transcript bytes, original-input association and exact matches.

#[path = "support/create_session_setup.rs"]
mod support;
use mdoc_core::{
    EncodedProximityTranscript, IsoEncodingProfile, ProximityHandoverMethod as Method, ReaderError,
    SessionSetupErrorReason as Reason, UnverifiedProximityTranscriptBytes,
    UnverifiedReaderKeyBytes, UnverifiedSessionEstablishment, encode_proximity_transcript,
    match_proximity_transcript, match_session_establishment_key,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::{KEY, TestError, reason, setup, with_local};
assert_impl_all!(EncodedProximityTranscript<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
assert_not_impl_any!(EncodedProximityTranscript<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn constructed_qr_bytes_match_independent_fixed_wire_fixture() -> Result<(), TestError> {
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        with_local(profile, Method::Qr, KEY, |expected, context, key| {
            assert_eq!(
                expected.as_encoded(),
                include_bytes!("../../../fuzz/seeds/session_setup/wrapped-qr")
            );
            assert_eq!(
                expected.view()?.transcript().as_encoded(),
                include_bytes!("../../../fuzz/seeds/session_setup/raw-qr")
            );
            assert!(core::ptr::eq(expected.context(), context));
            assert!(core::ptr::eq(expected.reader_key(), key));
            assert_eq!(
                format!("{expected:?}"),
                "EncodedProximityTranscript(REDACTED)"
            );
            let received = expected.view()?;
            let matched = match_proximity_transcript(&received, expected)?;
            assert!(core::ptr::eq(matched.received(), &received));
            assert!(core::ptr::eq(matched.expected(), expected));
            Ok(())
        })?;
    }
    Ok(())
}
#[test]
fn static_and_negotiated_encoding_preserve_binary_handover_messages() -> Result<(), TestError> {
    for (method, raw) in [
        (
            Method::NfcStatic,
            include_bytes!("../../../fuzz/seeds/session_setup/raw-static").as_slice(),
        ),
        (
            Method::NfcNegotiated,
            include_bytes!("../../../fuzz/seeds/session_setup/raw-negotiated").as_slice(),
        ),
    ] {
        with_local(
            IsoEncodingProfile::Iso2021,
            method,
            KEY,
            |expected, _, _| {
                assert_eq!(expected.view()?.transcript().as_encoded(), raw);
                Ok(())
            },
        )?;
    }
    Ok(())
}
#[test]
fn complete_wrapper_headers_must_match_local_bytes_even_in_2021() -> Result<(), TestError> {
    with_local(
        IsoEncodingProfile::Iso2021,
        Method::Qr,
        KEY,
        |expected, _, _| {
            for bytes in [
                include_bytes!("../../../fuzz/seeds/session_setup/wrapped-wide-outer-tag")
                    .as_slice(),
                include_bytes!("../../../fuzz/seeds/session_setup/wrapped-wide-first-tag"),
                include_bytes!("../../../fuzz/seeds/session_setup/wrapped-wide-reader-tag"),
            ] {
                let received = UnverifiedProximityTranscriptBytes::parse::<4096>(
                    bytes,
                    Method::Qr,
                    IsoEncodingProfile::Iso2021,
                )?;
                assert_eq!(
                    match_proximity_transcript(&received, expected)
                        .err()
                        .map(ReaderError::reason),
                    reason(Reason::TranscriptMismatch)
                );
            }
            Ok(())
        },
    )
}
#[test]
fn received_engagement_change_is_not_an_equivalent_local_transaction() -> Result<(), TestError> {
    with_local(
        IsoEncodingProfile::Iso2021,
        Method::Qr,
        KEY,
        |expected, _, _| {
            let mut changed = zeroize::Zeroizing::new(expected.as_encoded().to_vec());
            // Outer wrapper 4 + array 1 + engagement wrapper 4 + root minor offset 5.
            const MINOR_OFFSET: usize = 14;
            *changed.get_mut(MINOR_OFFSET).ok_or(TestError::Missing)? = b'2';
            let received = UnverifiedProximityTranscriptBytes::parse::<4096>(
                &changed,
                Method::Qr,
                IsoEncodingProfile::Iso2021,
            )?;
            assert_eq!(received.transcript().engagement().version().as_str(), "1.2");
            assert_eq!(
                match_proximity_transcript(&received, expected)
                    .err()
                    .map(ReaderError::reason),
                reason(Reason::TranscriptMismatch)
            );
            Ok(())
        },
    )
}
#[test]
fn local_encoding_preserves_actual_wide_reader_key_headers() -> Result<(), TestError> {
    let wide = include_bytes!("../../../fuzz/seeds/session_setup/reader-key-wide-tag");
    with_local(
        IsoEncodingProfile::Iso2021,
        Method::Qr,
        wide,
        |expected, _, _| {
            assert_eq!(
                expected.as_encoded(),
                include_bytes!("../../../fuzz/seeds/session_setup/wrapped-wide-reader-tag")
            );
            assert_eq!(
                expected.view()?.transcript().reader_key().as_encoded(),
                wide
            );
            let setup = setup(wide, &[])?;
            let setup = UnverifiedSessionEstablishment::parse::<4096>(
                setup.as_bytes(),
                IsoEncodingProfile::Iso2021,
            )?;
            match_session_establishment_key(&setup, expected)?;
            Ok(())
        },
    )
}
#[test]
fn establishment_match_checks_complete_key_wrapper_and_retains_actual_objects()
-> Result<(), TestError> {
    with_local(
        IsoEncodingProfile::Iso2021,
        Method::Qr,
        KEY,
        |expected, _, _| {
            let bytes = include_bytes!("../../../fuzz/seeds/session_setup/establishment");
            let setup =
                UnverifiedSessionEstablishment::parse::<4096>(bytes, IsoEncodingProfile::Iso2021)?;
            let matched = match_session_establishment_key(&setup, expected)?;
            assert!(core::ptr::eq(matched.establishment(), &setup));
            assert!(core::ptr::eq(matched.expected(), expected));
            let wide = include_bytes!("../../../fuzz/seeds/session_setup/establishment-wide-key");
            let setup =
                UnverifiedSessionEstablishment::parse::<4096>(wide, IsoEncodingProfile::Iso2021)?;
            assert_eq!(
                match_session_establishment_key(&setup, expected)
                    .err()
                    .map(ReaderError::reason),
                reason(Reason::ReaderKeyMismatch)
            );
            Ok(())
        },
    )
}
#[test]
fn key_match_deliberately_does_not_verify_ciphertext_integrity_or_request_content()
-> Result<(), TestError> {
    with_local(
        IsoEncodingProfile::Iso2021,
        Method::Qr,
        KEY,
        |expected, _, _| {
            for data in [b"".as_slice(), b"unauthenticated-synthetic-ciphertext"] {
                let bytes = setup(KEY, data)?;
                let setup = UnverifiedSessionEstablishment::parse::<4096>(
                    bytes.as_bytes(),
                    IsoEncodingProfile::Iso2021,
                )?;
                let matched = match_session_establishment_key(&setup, expected)?;
                assert_eq!(matched.establishment().encrypted_request(), data);
            }
            Ok(())
        },
    )
}
#[test]
fn profile_mismatch_is_explicit_for_encoding_and_both_receipts() -> Result<(), TestError> {
    with_local(
        IsoEncodingProfile::Iso2021,
        Method::Qr,
        KEY,
        |expected, context, _| {
            let key =
                UnverifiedReaderKeyBytes::parse::<4096>(KEY, IsoEncodingProfile::Edition2Draft)?;
            assert_eq!(
                encode_proximity_transcript::<4096>(context, &key)
                    .err()
                    .map(ReaderError::reason),
                reason(Reason::ProfileMismatch)
            );
            let received = UnverifiedProximityTranscriptBytes::parse::<4096>(
                expected.as_encoded(),
                Method::Qr,
                IsoEncodingProfile::Edition2Draft,
            )?;
            assert_eq!(
                match_proximity_transcript(&received, expected)
                    .err()
                    .map(ReaderError::reason),
                reason(Reason::ProfileMismatch)
            );
            let raw_static = include_bytes!("../../../fuzz/seeds/session_setup/raw-static");
            let value = codec_cbor::general::ValueRef::Bytes(raw_static);
            let bytes = support::encoded(&codec_cbor::general::ValueRef::Tag(24, &value))?;
            let received = UnverifiedProximityTranscriptBytes::parse::<4096>(
                bytes.as_bytes(),
                Method::NfcStatic,
                IsoEncodingProfile::Iso2021,
            )?;
            assert_eq!(
                match_proximity_transcript(&received, expected)
                    .err()
                    .map(ReaderError::reason),
                reason(Reason::MethodMismatch)
            );
            let bytes = setup(KEY, &[])?;
            let setup = UnverifiedSessionEstablishment::parse::<4096>(
                bytes.as_bytes(),
                IsoEncodingProfile::Edition2Draft,
            )?;
            assert_eq!(
                match_session_establishment_key(&setup, expected)
                    .err()
                    .map(ReaderError::reason),
                reason(Reason::ProfileMismatch)
            );
            Ok(())
        },
    )
}
#[test]
fn construction_respects_exact_wrapped_output_limit() -> Result<(), TestError> {
    with_local(
        IsoEncodingProfile::Iso2021,
        Method::Qr,
        KEY,
        |expected, context, key| {
            assert_eq!(expected.as_encoded().len(), 44);
            assert_eq!(
                encode_proximity_transcript::<44>(context, key)?.as_encoded(),
                expected.as_encoded()
            );
            assert_eq!(
                encode_proximity_transcript::<43>(context, key)
                    .err()
                    .map(ReaderError::reason),
                reason(Reason::OutputTooLarge)
            );
            assert_eq!(
                encode_proximity_transcript::<0>(context, key)
                    .err()
                    .map(ReaderError::reason),
                reason(Reason::OutputTooLarge)
            );
            Ok(())
        },
    )
}
