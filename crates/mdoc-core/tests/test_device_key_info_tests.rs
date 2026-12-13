// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact unverified key/policy/metadata association and schema regressions.

#[path = "support/create_device_key_info.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceKeyInfoErrorReason, ErrorReason, IsoEncodingProfile, KeyAuthorizationErrorReason,
    KeyInfo, KeyInfoEntry, ReaderError, UnverifiedDeviceKeyInfo, WireErrorReason,
};
use static_assertions::assert_not_impl_any;
use support::{TestError, map};

assert_not_impl_any!(UnverifiedDeviceKeyInfo<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(KeyInfo<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(KeyInfoEntry<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn golden_container_retains_exact_key_and_explicit_optional_absence() -> Result<(), TestError> {
    let input = b"\xa1\x69deviceKey\xa1\x01\x02";
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let info = UnverifiedDeviceKeyInfo::parse::<1024>(input, profile)?;
        assert_eq!(info.as_encoded(), input);
        assert_eq!(info.as_encoded().as_ptr(), input.as_ptr());
        assert_eq!(info.unverified_device_key_cbor(), &input[11..]);
        assert_eq!(
            info.unverified_device_key_cbor().as_ptr(),
            input[11..].as_ptr()
        );
        assert!(info.key_authorizations().is_none());
        assert!(info.key_info().is_none());
        assert_eq!(info.encoding_profile(), profile);
        assert_eq!(format!("{info:?}"), "UnverifiedDeviceKeyInfo(REDACTED)");
    }
    Ok(())
}

#[test]
fn policy_and_metadata_are_checked_and_borrow_the_same_container() -> Result<(), TestError> {
    let names = [ValueRef::Text("a")];
    let policy = [MapEntry::new(
        ValueRef::Text("nameSpaces"),
        ValueRef::Array(&names),
    )];
    let metadata = [MapEntry::new(ValueRef::Negative(7), ValueRef::Bool(false))];
    let input = map(&[
        MapEntry::new(ValueRef::Text("keyInfo"), ValueRef::Map(&metadata)),
        MapEntry::new(ValueRef::Text("deviceKey"), ValueRef::Map(&[])),
        MapEntry::new(ValueRef::Text("keyAuthorizations"), ValueRef::Map(&policy)),
    ])?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let info = UnverifiedDeviceKeyInfo::parse::<1024>(input.as_bytes(), profile)?;
        let authorization = info
            .key_authorizations()
            .ok_or(KeyAuthorizationErrorReason::MissingAuthorizations)
            .map_err(ReaderError::from)?;
        assert_eq!(authorization.namespace_count(), 1);
        let metadata = info
            .key_info()
            .ok_or(DeviceKeyInfoErrorReason::ExpectedKeyInfoMap)
            .map_err(ReaderError::from)?;
        assert_eq!(metadata.entry_count(), 1);
        for span in [
            authorization.as_encoded(),
            metadata.as_encoded(),
            info.unverified_device_key_cbor(),
        ] {
            assert!(
                input
                    .as_bytes()
                    .windows(span.len())
                    .any(|window| core::ptr::eq(window, span))
            );
        }
    }
    Ok(())
}

#[test]
fn present_empty_metadata_differs_from_absence_but_null_is_invalid() -> Result<(), TestError> {
    let input = map(&[
        MapEntry::new(ValueRef::Text("deviceKey"), ValueRef::Map(&[])),
        MapEntry::new(ValueRef::Text("keyInfo"), ValueRef::Map(&[])),
    ])?;
    let info =
        UnverifiedDeviceKeyInfo::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert!(
        info.key_info()
            .is_some_and(|v| v.entry_count() == 0 && v.as_encoded() == [0xa0])
    );
    for field in ["keyInfo", "keyAuthorizations"] {
        let input = map(&[
            MapEntry::new(ValueRef::Text("deviceKey"), ValueRef::Map(&[])),
            MapEntry::new(ValueRef::Text(field), ValueRef::Null),
        ])?;
        let expected = if field == "keyInfo" {
            ErrorReason::DeviceKeyInfo(DeviceKeyInfoErrorReason::ExpectedKeyInfoMap)
        } else {
            ErrorReason::KeyAuthorization(KeyAuthorizationErrorReason::ExpectedMap)
        };
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn container_does_not_misrepresent_opaque_key_as_verified_cose() -> Result<(), TestError> {
    // Even a private parameter is retained as unverified received data. Shared
    // COSE validation must exclude it before cryptographic use; this layer must
    // neither import it as a secret nor silently strip/reconstruct the key map.
    let key = [MapEntry::new(
        ValueRef::Negative(3),
        ValueRef::Bytes(&[0x55; 32]),
    )];
    let input = map(&[MapEntry::new(
        ValueRef::Text("deviceKey"),
        ValueRef::Map(&key),
    )])?;
    let info =
        UnverifiedDeviceKeyInfo::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(info.unverified_device_key_cbor(), &input.as_bytes()[11..]);
    assert!(info.key_authorizations().is_none());
    Ok(())
}

#[test]
fn exact_field_and_nested_policy_failures_are_distinct() -> Result<(), TestError> {
    for (input, reason) in [
        (&b"\xa0"[..], DeviceKeyInfoErrorReason::MissingDeviceKey),
        (&b"\x80"[..], DeviceKeyInfoErrorReason::ExpectedMap),
        (
            &b"\xa1\x00\xa0"[..],
            DeviceKeyInfoErrorReason::ExpectedTextKey,
        ),
        (
            &b"\xa1\x69deviceKey\xf6"[..],
            DeviceKeyInfoErrorReason::ExpectedDeviceKeyMap,
        ),
        (
            &b"\xa1\x69deviceKey\xd8\x65\xa0"[..],
            DeviceKeyInfoErrorReason::ExpectedDeviceKeyMap,
        ),
    ] {
        assert_eq!(
            failure(input, IsoEncodingProfile::Iso2021),
            Some(ErrorReason::DeviceKeyInfo(reason))
        );
    }
    let input = map(&[
        MapEntry::new(ValueRef::Text("deviceKey"), ValueRef::Map(&[])),
        MapEntry::new(ValueRef::Text("keyAuthorizations"), ValueRef::Map(&[])),
    ])?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::KeyAuthorization(
            KeyAuthorizationErrorReason::EmptyPolicy
        ))
    );
    Ok(())
}

#[test]
fn draft_rfu_fields_are_preserved_and_grant_no_key_or_authorization() -> Result<(), TestError> {
    let input = map(&[
        MapEntry::new(ValueRef::Text("future"), ValueRef::Bool(true)),
        MapEntry::new(ValueRef::Text("deviceKey"), ValueRef::Map(&[])),
    ])?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::DeviceKeyInfo(
            DeviceKeyInfoErrorReason::UnexpectedField
        ))
    );
    let info = UnverifiedDeviceKeyInfo::parse::<1024>(
        input.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    assert_eq!(info.as_encoded(), input.as_bytes());
    assert!(info.key_authorizations().is_none());
    let rfu_only = map(&[MapEntry::new(ValueRef::Text("future"), ValueRef::Map(&[]))])?;
    assert_eq!(
        failure(rfu_only.as_bytes(), IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::DeviceKeyInfo(
            DeviceKeyInfoErrorReason::MissingDeviceKey
        ))
    );
    Ok(())
}

#[test]
fn duplicate_fields_and_nonpreferred_headers_are_rejected_without_rewriting() {
    let duplicate = b"\xa2\x69deviceKey\xa0\x69deviceKey\xa0";
    assert_eq!(
        failure(duplicate, IsoEncodingProfile::Iso2021),
        Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
    );
    let nonminimal = b"\xb8\x01\x69deviceKey\xa0";
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        assert_eq!(
            failure(nonminimal, profile),
            Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
        );
    }
}

fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    UnverifiedDeviceKeyInfo::parse::<65_536>(input, profile)
        .err()
        .map(ReaderError::reason)
}
