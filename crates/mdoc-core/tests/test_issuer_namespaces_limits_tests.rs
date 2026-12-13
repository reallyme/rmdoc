// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact local resource ceilings for checked issuer namespace collections.

#[path = "support/create_issuer_namespaces.rs"]
mod support;

use codec_cbor::general::ValueRef;
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, IssuerNameSpaces, IssuerNamespacesErrorReason,
    MAX_ISSUER_NAMESPACES_ENCODED_BYTES, ReaderError,
};
use support::{TestError, collection, failure, item};

#[test]
fn exact_and_over_namespace_count_are_separate_from_schema_validity() -> Result<(), TestError> {
    let values = [item(0, "x", ValueRef::Null)?];
    let names: Vec<String> = (0..33).map(|n| format!("namespace-{n}")).collect();
    for count in [32, 33] {
        let groups: Vec<_> = names
            .iter()
            .take(count)
            .map(|name| (name.as_str(), &values[..]))
            .collect();
        let input = collection(&groups)?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            if count == 32 {
                None
            } else {
                Some(ErrorReason::IssuerNamespaces(
                    IssuerNamespacesErrorReason::TooManyNamespaces,
                ))
            }
        );
    }
    Ok(())
}

#[test]
fn exact_and_over_item_counts_apply_per_namespace_and_in_aggregate() -> Result<(), TestError> {
    let values: Result<Vec<_>, TestError> = (0..65_u64)
        .map(|id| item(id, &format!("element-{id}"), ValueRef::Null))
        .collect();
    let values = values?;
    for count in [64, 65] {
        let input = collection(&[("n", &values[..count])])?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            if count == 64 {
                None
            } else {
                Some(ErrorReason::IssuerNamespaces(
                    IssuerNamespacesErrorReason::TooManyItems,
                ))
            }
        );
    }
    let four = [
        ("a", &values[..64]),
        ("b", &values[..64]),
        ("c", &values[..64]),
        ("d", &values[..64]),
    ];
    let input = collection(&four)?;
    assert_eq!(
        IssuerNameSpaces::parse::<65536>(input.as_bytes(), IsoEncodingProfile::Iso2021)?
            .item_count(),
        256
    );
    let mut five = four.to_vec();
    five.push(("e", &values[..1]));
    let input = collection(&five)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::IssuerNamespaces(
            IssuerNamespacesErrorReason::TooManyTotalItems
        ))
    );
    Ok(())
}

#[test]
fn namespace_identifier_byte_cap_is_local_and_utf8_exact() -> Result<(), TestError> {
    let values = [item(0, "x", ValueRef::Null)?];
    for length in [255, 256] {
        let name = "n".repeat(length);
        let input = collection(&[(&name, &values)])?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            if length == 255 {
                None
            } else {
                Some(ErrorReason::IdentifierTooLong)
            }
        );
    }
    Ok(())
}

#[test]
fn exact_encoded_ceiling_accepts_and_one_extra_byte_fails_before_parsing() -> Result<(), TestError>
{
    let data = vec![0; MAX_ISSUER_NAMESPACES_ENCODED_BYTES];
    let probe = collection(&[("n", &[item(0, "x", ValueRef::Bytes(&data))?])])?;
    let overhead = probe
        .as_bytes()
        .len()
        .checked_sub(data.len())
        .ok_or(TestError::Arithmetic)?;
    let length = MAX_ISSUER_NAMESPACES_ENCODED_BYTES
        .checked_sub(overhead)
        .ok_or(TestError::Arithmetic)?;
    let input = collection(&[("n", &[item(0, "x", ValueRef::Bytes(&data[..length]))?])])?;
    assert_eq!(input.as_bytes().len(), MAX_ISSUER_NAMESPACES_ENCODED_BYTES);
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        IssuerNameSpaces::parse::<MAX_ISSUER_NAMESPACES_ENCODED_BYTES>(input.as_bytes(), profile)?;
        const LOWER: usize = match MAX_ISSUER_NAMESPACES_ENCODED_BYTES.checked_sub(1) {
            Some(value) => value,
            None => 0,
        };
        assert_eq!(
            IssuerNameSpaces::parse::<LOWER>(input.as_bytes(), profile)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::InputTooLarge)
        );
    }
    let extra = length.checked_add(1).ok_or(TestError::Arithmetic)?;
    let input = collection(&[("n", &[item(0, "x", ValueRef::Bytes(&data[..extra]))?])])?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
