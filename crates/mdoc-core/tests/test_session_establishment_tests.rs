// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact establishment/key envelopes, closed/RFU fields and bounded ciphertext.

#[path = "support/create_session_setup.rs"]
mod support;
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, ReaderError, SessionSetupErrorReason as Reason,
    UnverifiedReaderKeyBytes, UnverifiedSessionEstablishment, WireErrorReason,
};
use support::{KEY, TestError, reason, setup};

#[test]
fn exact_key_and_ciphertext_views_borrow_original_establishment() -> Result<(), TestError> {
    let input = include_bytes!("../../../fuzz/seeds/session_setup/establishment");
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = UnverifiedSessionEstablishment::parse::<4096>(input, profile)?;
        assert_eq!(view.as_encoded().as_ptr(), input.as_ptr());
        assert_eq!(view.reader_key().as_encoded(), KEY);
        assert_eq!(view.encrypted_request(), &[0; 16]);
        assert_eq!(
            format!("{view:?}"),
            "UnverifiedSessionEstablishment(REDACTED)"
        );
        assert_eq!(
            format!("{:?}", view.reader_key()),
            "UnverifiedReaderKeyBytes(REDACTED)"
        );
    }
    Ok(())
}
#[test]
fn required_fields_shape_and_ciphertext_type_have_fixed_reasons() {
    for (input, expected) in [
        (b"\x80".as_slice(), Reason::ExpectedMap),
        (b"\xa0", Reason::MissingReaderKey),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/establishment-no-key"),
            Reason::MissingReaderKey,
        ),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/establishment-no-data"),
            Reason::MissingData,
        ),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/establishment-bad-data"),
            Reason::InvalidData,
        ),
        (b"\xa1\x01\xf6", Reason::ExpectedTextKey),
    ] {
        assert_eq!(
            UnverifiedSessionEstablishment::parse::<4096>(input, IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(expected)
        );
    }
}
#[test]
fn present_empty_data_is_wire_shape_without_aead_success() -> Result<(), TestError> {
    let input = include_bytes!("../../../fuzz/seeds/session_setup/establishment-empty-data");
    assert!(
        UnverifiedSessionEstablishment::parse::<4096>(input, IsoEncodingProfile::Iso2021)?
            .encrypted_request()
            .is_empty()
    );
    Ok(())
}
#[test]
fn draft_status_rfu_does_not_create_a_session_data_control_command() -> Result<(), TestError> {
    let input = include_bytes!("../../../fuzz/seeds/session_setup/establishment-status-rfu");
    assert_eq!(
        UnverifiedSessionEstablishment::parse::<4096>(input, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::UnexpectedField)
    );
    let view =
        UnverifiedSessionEstablishment::parse::<4096>(input, IsoEncodingProfile::Edition2Draft)?;
    assert!(view.encrypted_request().is_empty());
    assert_eq!(view.as_encoded(), input);
    Ok(())
}
#[test]
fn key_map_stage_keeps_private_empty_and_other_map_payloads_unverified() -> Result<(), TestError> {
    for input in [
        include_bytes!("../../../fuzz/seeds/session_setup/reader-key-empty-map").as_slice(),
        include_bytes!("../../../fuzz/seeds/session_setup/reader-key-private-map"),
    ] {
        let key = UnverifiedReaderKeyBytes::parse::<4096>(input, IsoEncodingProfile::Iso2021)?;
        assert!(!key.unverified_key_cbor().is_empty());
    }
    let input = include_bytes!("../../../fuzz/seeds/session_setup/reader-key-nonmap");
    assert_eq!(
        UnverifiedReaderKeyBytes::parse::<4096>(input, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::ExpectedReaderKeyMap)
    );
    Ok(())
}
#[test]
fn key_tag_width_and_bstr_width_obey_different_2021_rules() -> Result<(), TestError> {
    let wide = include_bytes!("../../../fuzz/seeds/session_setup/reader-key-wide-tag");
    assert_eq!(
        UnverifiedReaderKeyBytes::parse::<4096>(wide, IsoEncodingProfile::Iso2021)?.as_encoded(),
        wide
    );
    assert_eq!(
        UnverifiedReaderKeyBytes::parse::<4096>(wide, IsoEncodingProfile::Edition2Draft)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    let length = include_bytes!("../../../fuzz/seeds/session_setup/reader-key-wide-length");
    assert_eq!(
        UnverifiedReaderKeyBytes::parse::<4096>(length, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    Ok(())
}
#[test]
fn duplicate_establishment_keys_and_caller_caps_are_checked() -> Result<(), TestError> {
    let input = include_bytes!("../../../fuzz/seeds/session_setup/duplicate-label");
    assert_eq!(
        UnverifiedSessionEstablishment::parse::<4096>(input, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
    );
    let input = include_bytes!("../../../fuzz/seeds/session_setup/establishment");
    assert_eq!(input.len(), 40);
    assert!(
        UnverifiedSessionEstablishment::parse::<40>(input, IsoEncodingProfile::Iso2021).is_ok()
    );
    assert_eq!(
        UnverifiedSessionEstablishment::parse::<39>(input, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let bad = setup(KEY, &[])?;
    assert!(!bad.as_bytes().is_empty());
    Ok(())
}
#[test]
fn whole_establishment_limit_is_inclusive() -> Result<(), TestError> {
    // Map 1 + reader label 11 + key 6 + data label 5 + long bstr head 5.
    const FIXTURE_OVERHEAD: usize = 28;
    let total = 1_048_576_usize;
    let data = zeroize::Zeroizing::new(vec![
        0;
        total
            .checked_sub(FIXTURE_OVERHEAD)
            .ok_or(TestError::Missing)?
    ]);
    let input = setup(KEY, &data)?;
    assert_eq!(input.as_bytes().len(), total);
    assert_eq!(
        UnverifiedSessionEstablishment::parse::<2000000>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021
        )?
        .encrypted_request()
        .len(),
        data.len()
    );
    // The shared encoder itself caps output at 1 MiB. An oversized declaration
    // need not be valid CBOR: the reader byte guard must run before decoding.
    let oversized = zeroize::Zeroizing::new(vec![0; 1_048_577]);
    assert_eq!(
        UnverifiedSessionEstablishment::parse::<2000000>(&oversized, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

#[test]
fn reader_key_wrapper_limit_accepts_exact_size_and_rejects_one_over() -> Result<(), TestError> {
    // Tag/bstr framing 5 + embedded map/key 99/bstr framing 6.
    const FIXTURE_OVERHEAD: usize = 11;
    for total in [16_384_usize, 16_385] {
        let bytes = zeroize::Zeroizing::new(vec![
            0;
            total
                .checked_sub(FIXTURE_OVERHEAD)
                .ok_or(TestError::Missing)?
        ]);
        let key = support::encoded(&codec_cbor::general::ValueRef::Map(&[
            codec_cbor::general::MapEntry::new(
                codec_cbor::general::ValueRef::Unsigned(99),
                codec_cbor::general::ValueRef::Bytes(&bytes),
            ),
        ]))?;
        let value = codec_cbor::general::ValueRef::Bytes(key.as_bytes());
        let wrapper = support::encoded(&codec_cbor::general::ValueRef::Tag(24, &value))?;
        assert_eq!(wrapper.as_bytes().len(), total);
        let result = UnverifiedReaderKeyBytes::parse::<20000>(
            wrapper.as_bytes(),
            IsoEncodingProfile::Iso2021,
        );
        if total == 16_384 {
            assert_eq!(result?.as_encoded().len(), total);
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                Some(ErrorReason::InputTooLarge)
            );
        }
    }
    Ok(())
}
