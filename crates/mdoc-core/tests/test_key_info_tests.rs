// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Full-range integer metadata and received encoding policy regressions.

#[path = "support/create_device_key_info.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceKeyInfoErrorReason, ErrorReason, IsoEncodingProfile, KeyInfo, KeyInfoLabelKind,
    ReaderError, WireErrorReason,
};
use support::{TestError, map};

#[test]
fn full_integer_label_ranges_and_arbitrary_values_remain_original() -> Result<(), TestError> {
    let input = map(&[
        MapEntry::new(ValueRef::Negative(u64::MAX), ValueRef::Null),
        MapEntry::new(ValueRef::Unsigned(u64::MAX), ValueRef::Bool(false)),
        MapEntry::new(ValueRef::Unsigned(0), ValueRef::Array(&[])),
        MapEntry::new(ValueRef::Negative(0), ValueRef::Map(&[])),
    ])?;
    let expected: [(&[u8], &[u8], KeyInfoLabelKind); 4] = [
        (
            b"\x3b\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\xf6",
            KeyInfoLabelKind::Proprietary,
        ),
        (
            b"\x1b\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\xf4",
            KeyInfoLabelKind::Reserved,
        ),
        (b"\x00", b"\x80", KeyInfoLabelKind::Reserved),
        (b"\x20", b"\xa0", KeyInfoLabelKind::Proprietary),
    ];
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let info = KeyInfo::parse::<1024>(input.as_bytes(), profile)?;
        assert_eq!(info.as_encoded().as_ptr(), input.as_bytes().as_ptr());
        assert_eq!(info.entry_count(), 4);
        for (actual, (label, value, kind)) in info.entries()?.zip(expected) {
            let actual = actual?;
            assert_eq!(actual.label_cbor(), label);
            assert_eq!(actual.value_cbor(), value);
            assert_eq!(actual.label_kind(), kind);
            for span in [actual.label_cbor(), actual.value_cbor()] {
                assert!(
                    input
                        .as_bytes()
                        .windows(span.len())
                        .any(|window| core::ptr::eq(window, span))
                );
            }
            assert_eq!(format!("{actual:?}"), "KeyInfoEntry(REDACTED)");
        }
        assert_eq!(format!("{info:?}"), "KeyInfo(REDACTED)");
    }
    Ok(())
}

#[test]
fn noninteger_labels_are_rejected_before_exposing_entries() -> Result<(), TestError> {
    for label in [
        ValueRef::Text("0"),
        ValueRef::Bool(false),
        ValueRef::Null,
        ValueRef::Bytes(&[0]),
    ] {
        let input = map(&[MapEntry::new(label, ValueRef::Null)])?;
        assert_eq!(
            KeyInfo::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::DeviceKeyInfo(
                DeviceKeyInfoErrorReason::ExpectedIntegerLabel
            ))
        );
    }
    Ok(())
}

#[test]
fn duplicate_integer_labels_and_trailing_data_are_not_accepted() {
    for (input, reason) in [
        (&b"\xa2\x20\xf6\x20\xf4"[..], WireErrorReason::DuplicateKey),
        (&b"\xa0\xf6"[..], WireErrorReason::MalformedCbor),
        (&b"\xbf\xff"[..], WireErrorReason::EncodingRule),
        (&b"\xa1\x20"[..], WireErrorReason::MalformedCbor),
    ] {
        assert_eq!(
            KeyInfo::parse::<1024>(input, IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Wire(reason))
        );
    }
}

#[test]
fn wide_tag_and_float_values_obey_explicit_iso_profile() -> Result<(), TestError> {
    for input in [
        &b"\xa1\x20\xd9\x00\x18\x41\xf6"[..],
        &b"\xa1\x20\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00"[..],
    ] {
        let info = KeyInfo::parse::<1024>(input, IsoEncodingProfile::Iso2021)?;
        assert_eq!(info.as_encoded(), input);
        assert_eq!(
            KeyInfo::parse::<1024>(input, IsoEncodingProfile::Edition2Draft)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
        );
    }
    Ok(())
}
