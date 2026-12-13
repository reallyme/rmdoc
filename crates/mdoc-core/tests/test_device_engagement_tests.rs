// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact engagement envelope/profile and protected borrowing regressions.

#[path = "support/create_engagement.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    EngagementCipherSuiteHint, EngagementErrorReason as Reason, EngagementField as Field,
    ErrorReason, IsoEncodingProfile, ReaderError, UnverifiedDeviceEngagement, WireErrorReason,
};
use support::{METHODS, TestError, device, encoded, entry, reason};

#[test]
fn exact_root_security_and_methods_borrow_received_bytes() -> Result<(), TestError> {
    let input = device("1.0", Some(METHODS), vec![], None)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), profile)?;
        assert_eq!(view.as_encoded().as_ptr(), input.as_bytes().as_ptr());
        assert_eq!(view.version().as_str(), "1.0");
        assert_eq!(
            view.security().cipher_suite_hint(),
            EngagementCipherSuiteHint::Suite1
        );
        assert_eq!(view.security().cipher_suite_cbor(), b"\x01");
        assert_eq!(view.security().unverified_device_key_cbor(), support::KEY);
        assert_eq!(
            view.security().e_device_key_bytes().as_payload().as_ptr(),
            view.security().unverified_device_key_cbor().as_ptr()
        );
        assert_eq!(
            view.retrieval_methods()
                .ok_or(TestError::Missing)?
                .method_count(),
            1
        );
        assert_eq!(
            view.retrieval_methods()
                .ok_or(TestError::Missing)?
                .as_encoded(),
            METHODS
        );
        assert!(view.capabilities().is_none());
        assert!(view.origin_infos_cbor().is_none());
    }
    Ok(())
}
#[test]
fn required_fields_and_integer_labels_have_fixed_reasons() {
    for (input, expected) in [
        (
            b"\x80".as_slice(),
            Reason::ExpectedMap(Field::DeviceEngagement),
        ),
        (b"\xa0", Reason::MissingField(Field::Version)),
        (b"\xa1\x00\x631.0", Reason::MissingField(Field::Security)),
        (b"\xa1\x00\xf6", Reason::ExpectedText(Field::Version)),
        (b"\xa1\x61x\x00", Reason::ExpectedIntegerLabel),
    ] {
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(input, IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(expected)
        );
    }
}
#[test]
fn root_full_range_extensions_are_ignored_without_losing_original_bytes() -> Result<(), TestError> {
    let input = device(
        "1.2",
        None,
        vec![
            entry(u64::MAX, ValueRef::Null),
            MapEntry::new(
                ValueRef::Negative(u64::MAX),
                ValueRef::Bytes(b"synthetic-extension"),
            ),
        ],
        None,
    )?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), profile)?;
        assert_eq!(view.as_encoded(), input.as_bytes());
        assert_eq!(view.version().as_str(), "1.2");
    }
    Ok(())
}
#[test]
fn legacy_and_draft_fields_are_interpreted_only_in_the_selected_profile() -> Result<(), TestError> {
    let input = device(
        "1.0",
        None,
        vec![entry(5, ValueRef::Null), entry(6, ValueRef::Unsigned(99))],
        None,
    )?;
    let view =
        UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert!(view.origin_infos_cbor().is_none());
    assert!(view.capabilities().is_none());
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft
        )
        .err()
        .map(ReaderError::reason),
        reason(Reason::ExpectedArray(Field::OriginInfos))
    );
    let input = device(
        "1.0",
        None,
        vec![entry(3, ValueRef::Bool(false)), entry(4, ValueRef::Null)],
        None,
    )?;
    let view = UnverifiedDeviceEngagement::parse::<4096>(
        input.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    assert!(view.legacy_server_retrieval_cbor().is_none());
    assert!(view.protocol_info_cbor().is_none());
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::ExpectedMap(Field::ServerMethods))
    );
    Ok(())
}
#[test]
fn duplicate_root_keys_and_trailing_data_are_rejected_by_shared_codec() -> Result<(), TestError> {
    for (input, expected) in [
        (
            b"\xa2\x00\x631.0\x00\x631.0".as_slice(),
            WireErrorReason::DuplicateKey,
        ),
        (b"\xa0\x00", WireErrorReason::MalformedCbor),
    ] {
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(input, IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Wire(expected))
        );
    }
    let truncated = include_bytes!("../../../fuzz/seeds/device_engagement/truncated");
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<4096>(truncated, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::MalformedCbor))
    );
    let base = include_bytes!("../../../fuzz/seeds/device_engagement/nfc-root");
    let deep = [
        b"\xa3".as_slice(),
        base.get(1..).ok_or(TestError::Missing)?,
        b"\x18\x63",
        &[0x81; 18],
        b"\xf6",
    ]
    .concat();
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<4096>(&deep, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
    Ok(())
}
#[test]
fn local_root_byte_and_origin_count_limits_are_explicit() -> Result<(), TestError> {
    let input = device("1.0", None, vec![], None)?;
    assert_eq!(input.as_bytes().len(), 15);
    assert!(
        UnverifiedDeviceEngagement::parse::<15>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .is_ok()
    );
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<14>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    for count in [32, 33] {
        let origins: Vec<_> = (0..count).map(|_| ValueRef::Null).collect();
        let input = device("1.1", None, vec![entry(5, ValueRef::Array(&origins))], None)?;
        let result = UnverifiedDeviceEngagement::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft,
        );
        if count == 32 {
            assert_eq!(
                result?.origin_infos_cbor().ok_or(TestError::Missing)?.len(),
                34
            );
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                reason(Reason::TooManyOrigins)
            );
        }
    }
    Ok(())
}
#[test]
fn absolute_root_limit_accepts_exact_size_and_rejects_one_over() -> Result<(), TestError> {
    // Base root 15 + unsigned label 99(2) + large byte-string header(5).
    const ROOT_WITH_LARGE_EXTENSION_OVERHEAD: usize = 22;
    for total in [131_072_usize, 131_073] {
        let payload = vec![
            0;
            total
                .checked_sub(ROOT_WITH_LARGE_EXTENSION_OVERHEAD)
                .ok_or(TestError::Missing)?
        ];
        let input = device(
            "1.0",
            None,
            vec![entry(99, ValueRef::Bytes(&payload))],
            None,
        )?;
        assert_eq!(input.as_bytes().len(), total);
        let result = UnverifiedDeviceEngagement::parse::<200000>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021,
        );
        if total == 131_072 {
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
#[test]
fn redacted_root_and_security_diagnostics_do_not_disclose_key_bytes() -> Result<(), TestError> {
    let input = device("1.0", None, vec![], None)?;
    let view =
        UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(format!("{view:?}"), "UnverifiedDeviceEngagement(REDACTED)");
    assert_eq!(
        format!("{:?}", view.security()),
        "UnverifiedEngagementSecurity(REDACTED)"
    );
    let input = encoded(&ValueRef::Map(&[entry(0, ValueRef::Unsigned(1))]))?;
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::ExpectedText(Field::Version))
    );
    Ok(())
}
