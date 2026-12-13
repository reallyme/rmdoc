// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact issuer namespace membership, ISO ID semantics and ambiguity regressions.

#[path = "support/create_issuer_namespaces.rs"]
mod support;

use codec_cbor::general::ValueRef;
use mdoc_core::{
    BorrowedNamespace, ElementIdentifier, ErrorReason, IsoEncodingProfile, IssuerItemErrorReason,
    IssuerNameSpaces, IssuerNamespace, IssuerNamespaceItems, IssuerNamespacesErrorReason,
    IssuerNamespacesIter, IssuerSignedItemBytes, MAX_ISO_DIGEST_ID, Namespace, ReaderError,
    SensitiveBytes, WireErrorReason,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::assert_not_impl_any;
use support::{TestError, collection, failure, item};

assert_not_impl_any!(IssuerNameSpaces<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(IssuerNamespace<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(BorrowedNamespace<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(IssuerNamespaceItems<'static>: Clone, Copy, core::fmt::Debug);
assert_not_impl_any!(IssuerNamespacesIter<'static>: Clone, Copy, core::fmt::Debug);

const PROFILES: [IsoEncodingProfile; 2] = [
    IsoEncodingProfile::Iso2021,
    IsoEncodingProfile::Edition2Draft,
];
const GOLDEN: &[u8] = b"\xa1\x61n\x81\xd8\x18\x58\x4f\xa4\x68digestID\x00\x66random\x50\
    \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
    \x71elementIdentifier\x6bage_over_21\x6celementValue\xf5";

fn ns_reason(reason: IssuerNamespacesErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::IssuerNamespaces(reason))
}

#[test]
fn fixed_known_wire_retains_map_array_wrapper_and_value_spans() -> Result<(), TestError> {
    let owner = SensitiveBytes::<1024>::copy_from_slice(GOLDEN)?;
    for profile in PROFILES {
        let parsed = IssuerNameSpaces::parse::<1024>(owner.as_slice(), profile)?;
        assert_eq!(parsed.namespace_count(), 1);
        assert_eq!(parsed.item_count(), 1);
        assert_eq!(parsed.profile(), profile);
        assert_eq!(parsed.as_encoded().as_ptr(), owner.as_slice().as_ptr());
        let namespace = parsed
            .find_namespace(&Namespace::new("n")?)?
            .ok_or(IssuerNamespacesErrorReason::EmptyNamespaces)?;
        assert_eq!(namespace.name().as_str(), "n");
        assert_eq!(
            namespace.name().as_str().as_ptr(),
            owner.as_slice()[2..].as_ptr()
        );
        assert_eq!(
            namespace.as_encoded_items().as_ptr(),
            owner.as_slice()[3..].as_ptr()
        );
        assert_eq!(namespace.item_count(), 1);
        let element = namespace
            .find_element(&ElementIdentifier::new("age_over_21")?)?
            .ok_or(IssuerNamespacesErrorReason::EmptyItems)?;
        assert_eq!(element.as_encoded(), &owner.as_slice()[4..]);
        assert_eq!(
            element.as_encoded().as_ptr(),
            owner.as_slice()[4..].as_ptr()
        );
        assert_eq!(element.element_value_cbor(), &[0xf5]);
        element.digest_id().ensure_iso_range()?;
        assert_eq!(
            namespace
                .find_digest(element.digest_id())?
                .ok_or(IssuerNamespacesErrorReason::EmptyItems)?
                .as_encoded(),
            element.as_encoded()
        );
    }
    let encoded = collection(&[("n", &[item(0, "age_over_21", ValueRef::Bool(true))?])])?;
    assert_eq!(encoded.as_bytes(), GOLDEN);
    Ok(())
}

#[test]
fn exact_range_is_distinct_from_lossless_individual_wire_uint() -> Result<(), TestError> {
    for id in [
        0,
        MAX_ISO_DIGEST_ID,
        MAX_ISO_DIGEST_ID
            .checked_add(1)
            .ok_or(TestError::Arithmetic)?,
        u64::MAX,
    ] {
        let wrapped = item(id, "x", ValueRef::Null)?;
        for profile in PROFILES {
            let single = IssuerSignedItemBytes::parse::<1024>(wrapped.as_bytes(), profile)?;
            assert_eq!(single.digest_id().value(), id);
            let expected = if id <= MAX_ISO_DIGEST_ID {
                None
            } else {
                Some(ErrorReason::IssuerItem(
                    IssuerItemErrorReason::DigestIdOutOfRange,
                ))
            };
            assert_eq!(
                single
                    .digest_id()
                    .ensure_iso_range()
                    .err()
                    .map(ReaderError::reason),
                expected
            );
            let input = collection(&[("n", &[item(id, "x", ValueRef::Null)?])])?;
            assert_eq!(failure(input.as_bytes(), profile), expected);
        }
    }
    Ok(())
}

#[test]
fn duplicate_digest_and_element_names_fail_with_separate_fixed_reasons() -> Result<(), TestError> {
    for (id, name, expected) in [
        (7, "b", IssuerNamespacesErrorReason::DuplicateDigestId),
        (
            8,
            "a",
            IssuerNamespacesErrorReason::DuplicateElementIdentifier,
        ),
        (7, "a", IssuerNamespacesErrorReason::DuplicateDigestId),
    ] {
        let items = [
            item(7, "a", ValueRef::Null)?,
            item(id, name, ValueRef::Bool(false))?,
        ];
        let encoded = collection(&[("n", &items)])?;
        for profile in PROFILES {
            assert_eq!(failure(encoded.as_bytes(), profile), ns_reason(expected));
        }
    }
    Ok(())
}

#[test]
fn same_ids_and_names_in_separate_namespaces_remain_distinct() -> Result<(), TestError> {
    let first = [item(7, "x", ValueRef::Bool(true))?];
    let second = [item(7, "x", ValueRef::Bool(false))?];
    let input = collection(&[("z", &first), ("a", &second)])?;
    let parsed = IssuerNameSpaces::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let names: Result<Vec<_>, ReaderError> = parsed
        .namespaces()?
        .map(|ns| Ok(ns?.name().as_str()))
        .collect();
    assert_eq!(names?, ["z", "a"]);
    for (name, expected) in [("z", &[0xf5][..]), ("a", &[0xf4][..])] {
        let namespace = parsed
            .find_namespace(&Namespace::new(name)?)?
            .ok_or(IssuerNamespacesErrorReason::EmptyNamespaces)?;
        let found = namespace
            .find_element(&ElementIdentifier::new("x")?)?
            .ok_or(IssuerNamespacesErrorReason::EmptyItems)?;
        assert_eq!(found.element_value_cbor(), expected);
        assert!(
            namespace
                .find_element(&ElementIdentifier::new("X")?)?
                .is_none()
        );
    }
    assert!(
        parsed
            .find_namespace(&Namespace::new("missing")?)?
            .is_none()
    );
    Ok(())
}

#[test]
fn item_iteration_keeps_original_order_and_absent_digest_does_not_fall_back()
-> Result<(), TestError> {
    let items = [
        item(9, "z", ValueRef::Null)?,
        item(3, "a", ValueRef::Bool(true))?,
    ];
    let input = collection(&[("n", &items)])?;
    let parsed = IssuerNameSpaces::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let namespace = parsed
        .find_namespace(&Namespace::new("n")?)?
        .ok_or(IssuerNamespacesErrorReason::EmptyNamespaces)?;
    let ids: Result<Vec<_>, ReaderError> = namespace
        .items()?
        .map(|item| Ok(item?.digest_id().value()))
        .collect();
    assert_eq!(ids?, [9, 3]);
    let absent = item(6, "missing", ValueRef::Null)?;
    let absent =
        IssuerSignedItemBytes::parse::<1024>(absent.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert!(namespace.find_digest(absent.digest_id())?.is_none());
    let invalid = item(u64::MAX, "missing", ValueRef::Null)?;
    let invalid =
        IssuerSignedItemBytes::parse::<1024>(invalid.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        namespace
            .find_digest(invalid.digest_id())
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::IssuerItem(
            IssuerItemErrorReason::DigestIdOutOfRange
        ))
    );
    Ok(())
}

#[test]
fn malformed_collection_types_empty_states_and_text_have_fixed_errors() {
    for (input, expected) in [
        (
            &[0x80][..],
            ErrorReason::IssuerNamespaces(IssuerNamespacesErrorReason::ExpectedMap),
        ),
        (
            &[0xa0][..],
            ErrorReason::IssuerNamespaces(IssuerNamespacesErrorReason::EmptyNamespaces),
        ),
        (
            &[0xa1, 0, 0x81, 0][..],
            ErrorReason::IssuerNamespaces(IssuerNamespacesErrorReason::ExpectedTextKey),
        ),
        (
            &[0xa1, 0x61, b'n', 0][..],
            ErrorReason::IssuerNamespaces(IssuerNamespacesErrorReason::ExpectedArray),
        ),
        (
            &[0xa1, 0x61, b'n', 0x80][..],
            ErrorReason::IssuerNamespaces(IssuerNamespacesErrorReason::EmptyItems),
        ),
        (&[0xa1, 0x60, 0x81, 0][..], ErrorReason::EmptyIdentifier),
        (
            &[0xa1, 0x61, 0xff, 0x81, 0][..],
            ErrorReason::Wire(WireErrorReason::InvalidText),
        ),
        (
            &[0xa2, 0x61, b'n', 0x80, 0x61, b'n', 0x80][..],
            ErrorReason::Wire(WireErrorReason::DuplicateKey),
        ),
        (
            &[0xbf, 0xff][..],
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            &[0xa1][..],
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
    ] {
        for profile in PROFILES {
            assert_eq!(failure(input, profile), Some(expected));
        }
    }
}

#[test]
fn embedded_item_validation_cannot_be_bypassed_by_valid_outer_map() {
    for (input, expected) in [
        (
            &[0xa1, 0x61, b'n', 0x81, 0][..],
            ErrorReason::Tag24(mdoc_core::Tag24ErrorReason::UnexpectedTag),
        ),
        (
            &[0xa1, 0x61, b'n', 0x81, 0xd8, 24, 0x41, 0][..],
            ErrorReason::IssuerItem(IssuerItemErrorReason::ExpectedMap),
        ),
        (
            &[0xa1, 0x61, b'n', 0x81, 0xd8, 24, 0x43, 0xa1, 0, 0][..],
            ErrorReason::IssuerItem(IssuerItemErrorReason::ExpectedTextKey),
        ),
    ] {
        for profile in PROFILES {
            assert_eq!(failure(input, profile), Some(expected));
        }
    }
}

#[test]
fn wide_wrapper_policy_and_trailing_bytes_remain_distinct() -> Result<(), TestError> {
    let mut wide = GOLDEN[..4].to_vec();
    wide.extend_from_slice(&[0xd9, 0, 24]);
    wide.extend_from_slice(&GOLDEN[6..]);
    let parsed = IssuerNameSpaces::parse::<1024>(&wide, IsoEncodingProfile::Iso2021)?;
    let namespace = parsed
        .find_namespace(&Namespace::new("n")?)?
        .ok_or(IssuerNamespacesErrorReason::EmptyNamespaces)?;
    let found = namespace
        .find_element(&ElementIdentifier::new("age_over_21")?)?
        .ok_or(IssuerNamespacesErrorReason::EmptyItems)?;
    assert_eq!(found.as_encoded(), &wide[4..]);
    assert_eq!(
        failure(&wide, IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    let mut trailing = GOLDEN.to_vec();
    trailing.push(0);
    assert_eq!(
        failure(&trailing, IsoEncodingProfile::Iso2021),
        Some(ErrorReason::Wire(WireErrorReason::MalformedCbor))
    );
    assert_eq!(
        IssuerNameSpaces::parse::<0>(GOLDEN, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

#[test]
fn namespace_identity_remains_exact_and_diagnostics_remain_redacted() -> Result<(), TestError> {
    let items = [item(0, "private-name-sentinel", ValueRef::Null)?];
    let input = collection(&[("é", &items), ("e\u{301}", &items)])?;
    let parsed = IssuerNameSpaces::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(format!("{parsed:?}"), "IssuerNameSpaces(REDACTED)");
    for name in ["é", "e\u{301}"] {
        let namespace = parsed
            .find_namespace(&Namespace::new(name)?)?
            .ok_or(IssuerNamespacesErrorReason::EmptyNamespaces)?;
        assert_eq!(namespace.name().as_str(), name);
        assert_eq!(format!("{namespace:?}"), "IssuerNamespace(REDACTED)");
        assert_eq!(
            format!("{:?}", namespace.name()),
            "BorrowedNamespace(REDACTED)"
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn duplicate_semantics_follow_namespace_qualified_identity(id in any::<u32>(), repeated in any::<bool>()) {
        let id = u64::from(id) & MAX_ISO_DIGEST_ID;
        let other = id ^ 1;
        let values = [item(id, "a", ValueRef::Null)?, item(if repeated {id} else {other}, "b", ValueRef::Null)?];
        let input = collection(&[("n", &values)])?;
        let expected = if repeated {ns_reason(IssuerNamespacesErrorReason::DuplicateDigestId)} else {None};
        for profile in PROFILES {prop_assert_eq!(failure(input.as_bytes(), profile), expected);}
    }
}
