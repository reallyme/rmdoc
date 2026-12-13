// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact parsed key policy, disjoint grant forms and fail-closed device coverage.

#[path = "support/create_key_authorizations.rs"]
mod support;

use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceKeyAuthorizationMatch, DeviceNameSpacesBytes, ElementIdentifier, ErrorReason,
    IsoEncodingProfile, KeyAuthorizationErrorReason, KeyAuthorizationScope, KeyAuthorizations,
    Namespace, ReaderError, SensitiveBytes, WireErrorReason, match_device_key_authorizations,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::assert_not_impl_any;
use support::{TestError, device, failure, policy};

assert_not_impl_any!(KeyAuthorizations<'static>: Clone,Copy,core::fmt::Display);
assert_not_impl_any!(DeviceKeyAuthorizationMatch<'static>: Clone,Copy,core::fmt::Display);

const PROFILES: [IsoEncodingProfile; 2] = [
    IsoEncodingProfile::Iso2021,
    IsoEncodingProfile::Edition2Draft,
];
const MIXED: &[u8] = b"\xa2\x6anameSpaces\x81\x61a\x6cdataElements\xa1\x61b\x81\x61x";

fn reason(reason: KeyAuthorizationErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::KeyAuthorization(reason))
}

#[test]
fn known_mixed_policy_keeps_raw_fields_and_both_independent_grant_forms() -> Result<(), TestError> {
    let owner = SensitiveBytes::<1024>::copy_from_slice(MIXED)?;
    for profile in PROFILES {
        let parsed = KeyAuthorizations::parse::<{ MIXED.len() }>(owner.as_slice(), profile)?;
        assert_eq!(parsed.as_encoded().as_ptr(), owner.as_slice().as_ptr());
        assert_eq!(parsed.name_spaces_cbor(), Some(&owner.as_slice()[12..15]));
        assert_eq!(
            parsed.name_spaces_cbor().map(<[u8]>::as_ptr),
            Some(owner.as_slice()[12..].as_ptr())
        );
        assert_eq!(parsed.data_elements_cbor(), Some(&owner.as_slice()[28..]));
        assert_eq!(parsed.namespace_count(), 2);
        assert_eq!(parsed.element_count(), 1);
        assert_eq!(parsed.profile(), profile);
        for (ns, id, expected) in [
            ("a", "any", Some(KeyAuthorizationScope::Namespace)),
            ("b", "x", Some(KeyAuthorizationScope::Element)),
            ("b", "y", None),
            ("c", "x", None),
        ] {
            assert_eq!(
                parsed.scope_for(&Namespace::new(ns)?, &ElementIdentifier::new(id)?)?,
                expected
            );
        }
    }
    Ok(())
}

#[test]
fn mixed_grants_cover_all_device_elements_and_result_borrows_the_exact_views()
-> Result<(), TestError> {
    let parsed = KeyAuthorizations::parse::<1024>(MIXED, IsoEncodingProfile::Iso2021)?;
    let encoded = device(&[("a", &["any", "x"]), ("b", &["x"])])?;
    let response = DeviceNameSpacesBytes::parse::<1024>(
        encoded.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    let matched = match_device_key_authorizations(Some(&parsed), &response)?;
    assert!(core::ptr::eq(
        matched
            .policy()
            .ok_or(KeyAuthorizationErrorReason::MissingAuthorizations)?,
        &parsed
    ));
    assert!(core::ptr::eq(matched.device_namespaces(), &response));
    assert_eq!(matched.matched_element_count(), 3);
    assert_eq!(
        matched.device_namespaces().as_encoded().as_ptr(),
        encoded.as_bytes().as_ptr()
    );
    Ok(())
}

#[test]
fn missing_policy_grants_no_elements_and_empty_device_data_is_explicit() -> Result<(), TestError> {
    let empty = device(&[])?;
    let empty =
        DeviceNameSpacesBytes::parse::<1024>(empty.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let matched = match_device_key_authorizations(None, &empty)?;
    assert!(matched.policy().is_none());
    assert_eq!(matched.matched_element_count(), 0);
    let parsed = KeyAuthorizations::parse::<1024>(MIXED, IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        match_device_key_authorizations(Some(&parsed), &empty)?.matched_element_count(),
        0
    );
    let populated = device(&[("a", &["x"])])?;
    let populated =
        DeviceNameSpacesBytes::parse::<1024>(populated.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        match_device_key_authorizations(None, &populated)
            .err()
            .map(ReaderError::reason),
        reason(KeyAuthorizationErrorReason::MissingAuthorizations)
    );
    Ok(())
}

#[test]
fn later_uncovered_elements_and_other_namespaces_cannot_hide_behind_early_grants()
-> Result<(), TestError> {
    let parsed = KeyAuthorizations::parse::<1024>(MIXED, IsoEncodingProfile::Iso2021)?;
    for groups in [
        &[("a", &["x"][..]), ("b", &["x", "y"][..])][..],
        &[("c", &["x"][..])][..],
    ] {
        let input = device(groups)?;
        let response =
            DeviceNameSpacesBytes::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
        assert_eq!(
            match_device_key_authorizations(Some(&parsed), &response)
                .err()
                .map(ReaderError::reason),
            reason(KeyAuthorizationErrorReason::ElementNotAuthorized)
        );
    }
    Ok(())
}

#[test]
fn overlap_is_forbidden_but_repeated_array_entries_do_not_expand_permissions()
-> Result<(), TestError> {
    let whole = [ValueRef::Text("a"), ValueRef::Text("a")];
    let ids = [ValueRef::Text("x"), ValueRef::Text("x")];
    for namespace in ["a", "b"] {
        let partial = [MapEntry::new(
            ValueRef::Text(namespace),
            ValueRef::Array(&ids),
        )];
        let fields = [
            MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Array(&whole)),
            MapEntry::new(ValueRef::Text("dataElements"), ValueRef::Map(&partial)),
        ];
        let input = policy(&fields)?;
        for profile in PROFILES {
            if namespace == "a" {
                assert_eq!(
                    failure(input.as_bytes(), profile),
                    reason(KeyAuthorizationErrorReason::NamespaceOverlap)
                );
            } else {
                let parsed = KeyAuthorizations::parse::<1024>(input.as_bytes(), profile)?;
                assert_eq!(parsed.namespace_count(), 3);
                assert_eq!(parsed.element_count(), 2);
                assert_eq!(
                    parsed.scope_for(&Namespace::new("b")?, &ElementIdentifier::new("x")?)?,
                    Some(KeyAuthorizationScope::Element)
                );
                assert_eq!(
                    parsed.scope_for(&Namespace::new("b")?, &ElementIdentifier::new("y")?)?,
                    None
                );
            }
        }
    }
    Ok(())
}

#[test]
fn unknown_draft_fields_are_retained_and_grant_nothing() -> Result<(), TestError> {
    let input = policy(&[MapEntry::new(
        ValueRef::Text("future"),
        ValueRef::Bool(true),
    )])?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        reason(KeyAuthorizationErrorReason::UnexpectedField)
    );
    let parsed =
        KeyAuthorizations::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Edition2Draft)?;
    assert_eq!(parsed.as_encoded(), input.as_bytes());
    assert_eq!(parsed.namespace_count(), 0);
    assert_eq!(parsed.element_count(), 0);
    assert!(parsed.name_spaces_cbor().is_none() && parsed.data_elements_cbor().is_none());
    assert_eq!(
        parsed.scope_for(&Namespace::new("a")?, &ElementIdentifier::new("x")?)?,
        None
    );
    let empty = device(&[])?;
    let empty =
        DeviceNameSpacesBytes::parse::<1024>(empty.as_bytes(), IsoEncodingProfile::Edition2Draft)?;
    assert_eq!(
        match_device_key_authorizations(Some(&parsed), &empty)?.matched_element_count(),
        0
    );
    let full = device(&[("a", &["x"])])?;
    let full =
        DeviceNameSpacesBytes::parse::<1024>(full.as_bytes(), IsoEncodingProfile::Edition2Draft)?;
    assert_eq!(
        match_device_key_authorizations(Some(&parsed), &full)
            .err()
            .map(ReaderError::reason),
        reason(KeyAuthorizationErrorReason::ElementNotAuthorized)
    );
    Ok(())
}

#[test]
fn all_known_grant_shapes_and_required_nonempty_containers_have_fixed_errors() {
    for (input, expected) in [
        (b"\x80".as_slice(), KeyAuthorizationErrorReason::ExpectedMap),
        (b"\xa0".as_slice(), KeyAuthorizationErrorReason::EmptyPolicy),
        (
            b"\xa1\x00\x00".as_slice(),
            KeyAuthorizationErrorReason::ExpectedTextKey,
        ),
        (
            b"\xa1\x6anameSpaces\xa0".as_slice(),
            KeyAuthorizationErrorReason::ExpectedNamespaceArray,
        ),
        (
            b"\xa1\x6anameSpaces\x80".as_slice(),
            KeyAuthorizationErrorReason::EmptyNamespaceArray,
        ),
        (
            b"\xa1\x6anameSpaces\x81\x00".as_slice(),
            KeyAuthorizationErrorReason::ExpectedNamespaceText,
        ),
        (
            b"\xa1\x6cdataElements\x80".as_slice(),
            KeyAuthorizationErrorReason::ExpectedElementMap,
        ),
        (
            b"\xa1\x6cdataElements\xa0".as_slice(),
            KeyAuthorizationErrorReason::EmptyElementMap,
        ),
        (
            b"\xa1\x6cdataElements\xa1\x00\x81\x61x".as_slice(),
            KeyAuthorizationErrorReason::ExpectedNamespaceText,
        ),
        (
            b"\xa1\x6cdataElements\xa1\x61n\xa0".as_slice(),
            KeyAuthorizationErrorReason::ExpectedElementArray,
        ),
        (
            b"\xa1\x6cdataElements\xa1\x61n\x80".as_slice(),
            KeyAuthorizationErrorReason::EmptyElementArray,
        ),
        (
            b"\xa1\x6cdataElements\xa1\x61n\x81\x00".as_slice(),
            KeyAuthorizationErrorReason::ExpectedElementText,
        ),
    ] {
        for profile in PROFILES {
            assert_eq!(failure(input, profile), reason(expected));
        }
    }
}

#[test]
fn identifiers_utf8_duplicates_depth_and_widths_receive_shared_validation() {
    for (input, expected) in [
        (
            b"\xa1\x6anameSpaces\x81\x60".as_slice(),
            ErrorReason::EmptyIdentifier,
        ),
        (
            b"\xa1\x6cdataElements\xa1\x60\x81\x61x".as_slice(),
            ErrorReason::EmptyIdentifier,
        ),
        (
            b"\xa1\x6cdataElements\xa1\x61a\x81\x60".as_slice(),
            ErrorReason::EmptyIdentifier,
        ),
        (
            b"\xa1\x6anameSpaces\x81\x61\xff".as_slice(),
            ErrorReason::Wire(WireErrorReason::InvalidText),
        ),
        (
            b"\xa2\x6anameSpaces\x81\x61a\x6anameSpaces\x81\x61b".as_slice(),
            ErrorReason::Wire(WireErrorReason::DuplicateKey),
        ),
        (
            b"\xa1\x6cdataElements\xa2\x61n\x81\x61x\x61n\x81\x61y".as_slice(),
            ErrorReason::Wire(WireErrorReason::DuplicateKey),
        ),
        (
            b"\xb8\x01\x6anameSpaces\x81\x61a".as_slice(),
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            b"\xa1\x6anameSpaces\x98\x01\x61a".as_slice(),
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            b"\xa1".as_slice(),
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
        (
            b"\xa1\x6anameSpaces\x81\x61a\x00".as_slice(),
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
    ] {
        for profile in PROFILES {
            assert_eq!(failure(input, profile), Some(expected));
        }
    }
    let mut deep = b"\xa1\x66future".to_vec();
    deep.extend_from_slice(&[0x81; 18]);
    deep.push(0);
    assert_eq!(
        failure(&deep, IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
}

#[test]
fn exact_unicode_case_and_whitespace_identity_is_preserved() -> Result<(), TestError> {
    let names = [ValueRef::Text("é"), ValueRef::Text(" ")];
    let ids = [ValueRef::Text("x")];
    let partial = [MapEntry::new(
        ValueRef::Text("e\u{301}"),
        ValueRef::Array(&ids),
    )];
    let fields = [
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Array(&names)),
        MapEntry::new(ValueRef::Text("dataElements"), ValueRef::Map(&partial)),
    ];
    let input = policy(&fields)?;
    let parsed = KeyAuthorizations::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    for (ns, id, expected) in [
        ("é", "X", Some(KeyAuthorizationScope::Namespace)),
        ("e\u{301}", "x", Some(KeyAuthorizationScope::Element)),
        ("e\u{301}", "X", None),
        (" ", "x", Some(KeyAuthorizationScope::Namespace)),
    ] {
        assert_eq!(
            parsed.scope_for(&Namespace::new(ns)?, &ElementIdentifier::new(id)?)?,
            expected
        );
    }
    Ok(())
}

#[test]
fn diagnostics_are_redacted_and_caller_byte_caps_precede_shape_checks() -> Result<(), TestError> {
    let parsed = KeyAuthorizations::parse::<1024>(MIXED, IsoEncodingProfile::Iso2021)?;
    let encoded = device(&[("b", &["x"])])?;
    let response =
        DeviceNameSpacesBytes::parse::<1024>(encoded.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let matched = match_device_key_authorizations(Some(&parsed), &response)?;
    assert_eq!(format!("{parsed:?}"), "KeyAuthorizations(REDACTED)");
    assert_eq!(
        format!("{matched:?}"),
        "DeviceKeyAuthorizationMatch(REDACTED)"
    );
    assert_eq!(
        KeyAuthorizations::parse::<0>(MIXED, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    const LOWER: usize = match MIXED.len().checked_sub(1) {
        Some(value) => value,
        None => 0,
    };
    assert_eq!(
        KeyAuthorizations::parse::<LOWER>(MIXED, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    assert_eq!(
        core::mem::size_of::<ReaderError>(),
        core::mem::size_of::<ErrorReason>()
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn generated_grant_matrix_matches_independent_membership(mask in 1_u8..16,whole in any::<bool>(),target_whole in any::<bool>(),selected in 0_usize..4) {
        let options=[(1,"x"),(2,"y"),(4,"z"),(8,"w")];
        let ids:Vec<_>=options.iter().filter(|(flag,_)|mask&flag!=0).map(|(_,name)|ValueRef::Text(name)).collect();
        let partial=[MapEntry::new(ValueRef::Text("b"),ValueRef::Array(&ids))];
        let names=[ValueRef::Text("a")];
        let mut fields=vec![MapEntry::new(ValueRef::Text("dataElements"),ValueRef::Map(&partial))];
        if whole {fields.push(MapEntry::new(ValueRef::Text("nameSpaces"),ValueRef::Array(&names)));}
        let encoded=policy(&fields)?;
        let parsed=KeyAuthorizations::parse::<1024>(encoded.as_bytes(),IsoEncodingProfile::Iso2021)?;
        let (flag,id)=options.get(selected).ok_or(ReaderError::new(ErrorReason::LengthOverflow))?;
        let ns=if target_whole {"a"} else {"b"};
        let expected=if target_whole {whole} else {mask&flag!=0};
        let encoded=device(&[(ns,&[*id])])?;
        let response=DeviceNameSpacesBytes::parse::<1024>(encoded.as_bytes(),IsoEncodingProfile::Iso2021)?;
        prop_assert_eq!(match_device_key_authorizations(Some(&parsed),&response).is_ok(),expected);
        prop_assert_eq!(parsed.scope_for(&Namespace::new(ns)?,&ElementIdentifier::new(id)?)?.is_some(),expected);
    }
}
