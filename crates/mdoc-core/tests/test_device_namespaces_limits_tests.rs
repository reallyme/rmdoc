// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local byte/count and identifier boundaries for exact device namespaces.

#[path = "support/create_device_namespaces.rs"]
mod support;

use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceNameSpacesBytes, DeviceNamespacesErrorReason, ErrorReason, IsoEncodingProfile,
    MAX_DEVICE_NAMESPACES_ENCODED_BYTES, ReaderError,
};
use support::{TestError, collection, failure};

#[test]
fn exact_and_over_namespace_count_are_local_policy() -> Result<(), TestError> {
    let elements = [MapEntry::new(ValueRef::Text("x"), ValueRef::Null)];
    let names: Vec<_> = (0..33).map(|n| format!("n-{n}")).collect();
    for count in [32, 33] {
        let groups: Vec<_> = names
            .iter()
            .take(count)
            .map(|n| (n.as_str(), &elements[..]))
            .collect();
        let input = collection(&groups)?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            if count == 32 {
                None
            } else {
                Some(ErrorReason::DeviceNamespaces(
                    DeviceNamespacesErrorReason::TooManyNamespaces,
                ))
            }
        );
    }
    Ok(())
}

#[test]
fn namespace_and_aggregate_element_counts_have_exact_boundaries() -> Result<(), TestError> {
    let names: Vec<_> = (0..65).map(|n| format!("element-{n}")).collect();
    let elements: Vec<_> = names
        .iter()
        .map(|n| MapEntry::new(ValueRef::Text(n), ValueRef::Null))
        .collect();
    for count in [64, 65] {
        let input = collection(&[("n", &elements[..count])])?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            if count == 64 {
                None
            } else {
                Some(ErrorReason::DeviceNamespaces(
                    DeviceNamespacesErrorReason::TooManyElements,
                ))
            }
        );
    }
    let groups = [
        ("a", &elements[..64]),
        ("b", &elements[..64]),
        ("c", &elements[..64]),
        ("d", &elements[..64]),
    ];
    let input = collection(&groups)?;
    assert_eq!(
        DeviceNameSpacesBytes::parse::<65536>(input.as_bytes(), IsoEncodingProfile::Iso2021)?
            .element_count(),
        256
    );
    let mut five = groups.to_vec();
    five.push(("e", &elements[..1]));
    let input = collection(&five)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::DeviceNamespaces(
            DeviceNamespacesErrorReason::TooManyTotalElements
        ))
    );
    Ok(())
}

#[test]
fn namespace_and_element_identifiers_apply_exact_utf8_byte_caps() -> Result<(), TestError> {
    for length in [255, 256] {
        let text = "x".repeat(length);
        let elements = [MapEntry::new(ValueRef::Text(&text), ValueRef::Null)];
        for ns in [&text[..], "n"] {
            let input = collection(&[(ns, &elements)])?;
            assert_eq!(
                failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
                if length == 255 {
                    None
                } else {
                    Some(ErrorReason::IdentifierTooLong)
                }
            );
        }
    }
    Ok(())
}

#[test]
fn complete_wrapper_byte_ceiling_is_checked_before_framing() -> Result<(), TestError> {
    let data = vec![0; MAX_DEVICE_NAMESPACES_ENCODED_BYTES];
    let fields = [MapEntry::new(ValueRef::Text("x"), ValueRef::Bytes(&data))];
    let probe = collection(&[("n", &fields)])?;
    let arithmetic = ReaderError::new(ErrorReason::LengthOverflow);
    let overhead = probe
        .as_bytes()
        .len()
        .checked_sub(data.len())
        .ok_or(arithmetic)?;
    let length = MAX_DEVICE_NAMESPACES_ENCODED_BYTES
        .checked_sub(overhead)
        .ok_or(arithmetic)?;
    let fields = [MapEntry::new(
        ValueRef::Text("x"),
        ValueRef::Bytes(&data[..length]),
    )];
    let input = collection(&[("n", &fields)])?;
    assert_eq!(input.as_bytes().len(), MAX_DEVICE_NAMESPACES_ENCODED_BYTES);
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        DeviceNameSpacesBytes::parse::<MAX_DEVICE_NAMESPACES_ENCODED_BYTES>(
            input.as_bytes(),
            profile,
        )?;
        const LOWER: usize = match MAX_DEVICE_NAMESPACES_ENCODED_BYTES.checked_sub(1) {
            Some(value) => value,
            None => 0,
        };
        assert_eq!(
            DeviceNameSpacesBytes::parse::<LOWER>(input.as_bytes(), profile)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::InputTooLarge)
        );
    }
    let extra = length.checked_add(1).ok_or(arithmetic)?;
    let fields = [MapEntry::new(
        ValueRef::Text("x"),
        ValueRef::Bytes(&data[..extra]),
    )];
    let input = collection(&[("n", &fields)])?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
