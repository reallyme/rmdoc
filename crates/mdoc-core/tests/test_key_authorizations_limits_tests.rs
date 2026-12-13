// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact local work and byte limits for received key authorization policy.

#[path = "support/create_key_authorizations.rs"]
mod support;

use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceNameSpacesBytes, ErrorReason, IsoEncodingProfile, KeyAuthorizationErrorReason,
    KeyAuthorizations, MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES, ReaderError,
    match_device_key_authorizations,
};
use support::{TestError, device, failure, policy};

#[test]
fn whole_and_individual_namespace_grants_share_one_local_budget() -> Result<(), TestError> {
    for count in [32, 33] {
        let names: Vec<_> = (0..count).map(|_| ValueRef::Text("a")).collect();
        let encoded = policy(&[MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Array(&names),
        )])?;
        assert_eq!(
            failure(encoded.as_bytes(), IsoEncodingProfile::Iso2021),
            if count == 32 {
                None
            } else {
                Some(ErrorReason::KeyAuthorization(
                    KeyAuthorizationErrorReason::TooManyNamespaces,
                ))
            }
        );
    }
    let ids = [ValueRef::Text("x")];
    let names: Vec<_> = (0..32).map(|n| format!("n-{n}")).collect();
    for count in [31, 32] {
        let partial: Vec<_> = names
            .iter()
            .take(count)
            .map(|n| MapEntry::new(ValueRef::Text(n), ValueRef::Array(&ids)))
            .collect();
        let whole = [ValueRef::Text("a")];
        let encoded = policy(&[
            MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Array(&whole)),
            MapEntry::new(ValueRef::Text("dataElements"), ValueRef::Map(&partial)),
        ])?;
        assert_eq!(
            failure(encoded.as_bytes(), IsoEncodingProfile::Iso2021),
            if count == 31 {
                None
            } else {
                Some(ErrorReason::KeyAuthorization(
                    KeyAuthorizationErrorReason::TooManyNamespaces,
                ))
            }
        );
    }
    Ok(())
}

#[test]
fn repeated_element_entries_consume_per_namespace_and_aggregate_work_budget()
-> Result<(), TestError> {
    for count in [64, 65] {
        let ids: Vec<_> = (0..count).map(|_| ValueRef::Text("x")).collect();
        let partial = [MapEntry::new(ValueRef::Text("a"), ValueRef::Array(&ids))];
        let encoded = policy(&[MapEntry::new(
            ValueRef::Text("dataElements"),
            ValueRef::Map(&partial),
        )])?;
        assert_eq!(
            failure(encoded.as_bytes(), IsoEncodingProfile::Iso2021),
            if count == 64 {
                None
            } else {
                Some(ErrorReason::KeyAuthorization(
                    KeyAuthorizationErrorReason::TooManyElements,
                ))
            }
        );
    }
    let ids: Vec<_> = (0..64).map(|_| ValueRef::Text("x")).collect();
    let extra = [ValueRef::Text("y")];
    for over in [false, true] {
        let mut partial: Vec<_> = ["a", "b", "c", "d"]
            .into_iter()
            .map(|n| MapEntry::new(ValueRef::Text(n), ValueRef::Array(&ids)))
            .collect();
        if over {
            partial.push(MapEntry::new(ValueRef::Text("e"), ValueRef::Array(&extra)));
        }
        let encoded = policy(&[MapEntry::new(
            ValueRef::Text("dataElements"),
            ValueRef::Map(&partial),
        )])?;
        assert_eq!(
            failure(encoded.as_bytes(), IsoEncodingProfile::Iso2021),
            if over {
                Some(ErrorReason::KeyAuthorization(
                    KeyAuthorizationErrorReason::TooManyTotalElements,
                ))
            } else {
                None
            }
        );
    }
    Ok(())
}

#[test]
fn maximum_unique_element_grants_cover_a_maximum_device_response() -> Result<(), TestError> {
    let names: Vec<_> = (0..64).map(|n| format!("e-{n}")).collect();
    let ids: Vec<_> = names.iter().map(|n| ValueRef::Text(n)).collect();
    let partial: Vec<_> = ["a", "b", "c", "d"]
        .into_iter()
        .map(|n| MapEntry::new(ValueRef::Text(n), ValueRef::Array(&ids)))
        .collect();
    let encoded = policy(&[MapEntry::new(
        ValueRef::Text("dataElements"),
        ValueRef::Map(&partial),
    )])?;
    let parsed =
        KeyAuthorizations::parse::<65536>(encoded.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(parsed.element_count(), 256);
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let encoded = device(&[("a", &names), ("b", &names), ("c", &names), ("d", &names)])?;
    let response =
        DeviceNameSpacesBytes::parse::<65536>(encoded.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        match_device_key_authorizations(Some(&parsed), &response)?.matched_element_count(),
        256
    );
    Ok(())
}

#[test]
fn namespace_and_element_identifier_caps_are_utf8_byte_limits() -> Result<(), TestError> {
    for count in [255, 256] {
        let text = "x".repeat(count);
        let names = [ValueRef::Text(&text)];
        let encoded = policy(&[MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Array(&names),
        )])?;
        let expected = if count == 255 {
            None
        } else {
            Some(ErrorReason::IdentifierTooLong)
        };
        assert_eq!(
            failure(encoded.as_bytes(), IsoEncodingProfile::Iso2021),
            expected
        );
        let ids = [ValueRef::Text("x")];
        let partial = [MapEntry::new(ValueRef::Text(&text), ValueRef::Array(&ids))];
        let encoded = policy(&[MapEntry::new(
            ValueRef::Text("dataElements"),
            ValueRef::Map(&partial),
        )])?;
        assert_eq!(
            failure(encoded.as_bytes(), IsoEncodingProfile::Iso2021),
            expected
        );
        let partial = [MapEntry::new(ValueRef::Text("a"), ValueRef::Array(&names))];
        let encoded = policy(&[MapEntry::new(
            ValueRef::Text("dataElements"),
            ValueRef::Map(&partial),
        )])?;
        assert_eq!(
            failure(encoded.as_bytes(), IsoEncodingProfile::Iso2021),
            expected
        );
    }
    Ok(())
}

#[test]
fn exact_policy_byte_cap_precedes_schema_and_can_be_lowered() -> Result<(), TestError> {
    let data = vec![0; MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES];
    let encoded = policy(&[MapEntry::new(
        ValueRef::Text("future"),
        ValueRef::Bytes(&data),
    )])?;
    let arithmetic = ReaderError::new(ErrorReason::LengthOverflow);
    let overhead = encoded
        .as_bytes()
        .len()
        .checked_sub(data.len())
        .ok_or(arithmetic)?;
    let length = MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES
        .checked_sub(overhead)
        .ok_or(arithmetic)?;
    let encoded = policy(&[MapEntry::new(
        ValueRef::Text("future"),
        ValueRef::Bytes(&data[..length]),
    )])?;
    assert_eq!(
        encoded.as_bytes().len(),
        MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES
    );
    KeyAuthorizations::parse::<MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES>(
        encoded.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    const LOWER: usize = match MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES.checked_sub(1) {
        Some(value) => value,
        None => 0,
    };
    assert_eq!(
        KeyAuthorizations::parse::<LOWER>(encoded.as_bytes(), IsoEncodingProfile::Edition2Draft)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let extra = length.checked_add(1).ok_or(arithmetic)?;
    let encoded = policy(&[MapEntry::new(
        ValueRef::Text("future"),
        ValueRef::Bytes(&data[..extra]),
    )])?;
    assert_eq!(
        failure(encoded.as_bytes(), IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
