// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact retrieval methods wire boundary regressions.

#[path = "support/create_retrieval.rs"]
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{
    DeviceRetrievalMethods, ErrorReason, IsoEncodingProfile, ReaderError,
    RetrievalErrorReason as Reason, RetrievalField, RetrievalOptions, UnsupportedRetrievalReason,
    WireErrorReason,
};
use support::{TestError, encoded, nfc, one, reason};

#[test]
fn known_and_unsupported_methods_keep_exact_order_full_codes_and_parent() -> Result<(), TestError> {
    let input = include_bytes!("../../../fuzz/seeds/retrieval_methods/mixed-repeated");
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(input, IsoEncodingProfile::Edition2Draft)
            .err()
            .map(ReaderError::reason),
        reason(Reason::DuplicateMethod)
    );
    for profile in [IsoEncodingProfile::Iso2021] {
        let view = DeviceRetrievalMethods::parse::<4096>(input, profile)?;
        assert_eq!(view.as_encoded().as_ptr(), input.as_ptr());
        assert_eq!(view.method_count(), 5);
        for (index, method) in view.methods()?.enumerate() {
            let method = method?;
            assert_eq!(method.position(), index);
            assert!(core::ptr::eq(method.collection(), &view));
            assert_eq!(method.version_code(), 1);
            match index {
                0 | 4 => assert!(matches!(method.options(), RetrievalOptions::Nfc(_))),
                1 => assert!(matches!(
                    method.options(),
                    RetrievalOptions::Unsupported(UnsupportedRetrievalReason::WifiAware)
                )),
                2 | 3 => assert!(matches!(
                    method.options(),
                    RetrievalOptions::Unsupported(UnsupportedRetrievalReason::ReservedType)
                )),
                _ => return Err(TestError::Missing),
            }
            if index == 3 {
                assert_eq!(method.method_type_code(), u64::MAX);
            }
        }
    }
    Ok(())
}
#[test]
fn unknown_versions_keep_opaque_options_without_using_known_schema() -> Result<(), TestError> {
    for kind in [1, 2, 3] {
        let input = one(kind, u64::MAX, ValueRef::Null)?;
        let view =
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
        let method = view.methods()?.next().ok_or(TestError::Missing)??;
        assert_eq!(method.version_code(), u64::MAX);
        assert_eq!(method.options_cbor(), b"\xf6");
        assert!(matches!(
            method.options(),
            RetrievalOptions::Unsupported(UnsupportedRetrievalReason::Version)
        ));
    }
    Ok(())
}
#[test]
fn malformed_arrays_and_unsigned_header_types_have_stable_reasons() {
    for (input, expected) in [
        (b"\xa0".as_slice(), Reason::ExpectedArray),
        (b"\x80", Reason::EmptyMethods),
        (b"\x81\xa0", Reason::ExpectedArray),
        (b"\x81\x82\x01\x01", Reason::MethodArity),
        (b"\x81\x84\x01\x01\xa0\x00", Reason::MethodArity),
        (
            b"\x81\x83\x20\x01\xa0",
            Reason::ExpectedUnsigned(RetrievalField::MethodType),
        ),
        (
            b"\x81\x83\x01\x20\xa0",
            Reason::ExpectedUnsigned(RetrievalField::Version),
        ),
    ] {
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input, IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(expected)
        );
    }
}
#[test]
fn count_and_caller_byte_limits_are_enforced() -> Result<(), TestError> {
    let method = [
        ValueRef::Unsigned(99),
        ValueRef::Unsigned(1),
        ValueRef::Null,
    ];
    for (count, accepted) in [(32, true), (33, false)] {
        let methods: Vec<_> = (0..count).map(|_| ValueRef::Array(&method)).collect();
        let input = encoded(&ValueRef::Array(&methods))?;
        let result =
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021);
        if accepted {
            assert_eq!(result?.method_count(), count);
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                reason(Reason::TooManyMethods)
            );
        }
    }
    let input = nfc(255, 256)?;
    assert_eq!(input.as_bytes().len(), 12);
    assert!(
        DeviceRetrievalMethods::parse::<12>(input.as_bytes(), IsoEncodingProfile::Iso2021).is_ok()
    );
    assert_eq!(
        DeviceRetrievalMethods::parse::<11>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
#[test]
fn later_malformed_method_never_returns_a_partial_collection() {
    let input = include_bytes!("../../../fuzz/seeds/retrieval_methods/later-invalid");
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(input, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::MethodArity)
    );
}

#[test]
fn absolute_byte_cap_and_profile_specific_tags_are_enforced() -> Result<(), TestError> {
    let large = vec![0; 65_536];
    let input = one(99, 1, ValueRef::Bytes(&large))?;
    assert_eq!(
        DeviceRetrievalMethods::parse::<100000>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let input = include_bytes!("../../../fuzz/seeds/retrieval_methods/wide-tag-options");
    assert!(DeviceRetrievalMethods::parse::<4096>(input, IsoEncodingProfile::Iso2021).is_ok());
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(input, IsoEncodingProfile::Edition2Draft)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    Ok(())
}
#[test]
fn encoding_truncation_depth_and_duplicate_rules_stay_in_codec() {
    for (input, expected) in [
        (b"\x81\x83\x01".as_slice(), WireErrorReason::MalformedCbor),
        (b"\x81\x83\x01\x01\xbf\xff", WireErrorReason::EncodingRule),
        (b"\x81\x83\x18\x01\x01\xa0", WireErrorReason::EncodingRule),
        (
            include_bytes!("../../../fuzz/seeds/retrieval_methods/duplicate-label").as_slice(),
            WireErrorReason::DuplicateKey,
        ),
    ] {
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input, IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Wire(expected))
        );
    }
    let deep = [
        vec![0x81, 0x83, 0x18, 0x63, 0x01],
        vec![0x81; 18],
        vec![0xf6],
    ]
    .concat();
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(&deep, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
}
#[test]
fn draft_unsigned_rfu_options_preserve_known_modes_and_2021_stays_closed() -> Result<(), TestError>
{
    let input = support::ble(false, false, Some(support::entry(99, ValueRef::Null)))?;
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::UnexpectedOption)
    );
    let view =
        DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Edition2Draft)?;
    assert_eq!(view.as_encoded(), input.as_bytes());
    Ok(())
}
#[test]
fn diagnostics_hide_connection_identifiers_and_opaque_option_bytes() -> Result<(), TestError> {
    let input = support::ble(true, false, None)?;
    let view =
        DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let method = view.methods()?.next().ok_or(TestError::Missing)??;
    assert_eq!(format!("{view:?}"), "DeviceRetrievalMethods(REDACTED)");
    assert_eq!(format!("{method:?}"), "DeviceRetrievalMethod(REDACTED)");
    assert_eq!(
        format!("{:?}", method.options()),
        "Ble(BleRetrievalOptions(REDACTED))"
    );
    Ok(())
}
