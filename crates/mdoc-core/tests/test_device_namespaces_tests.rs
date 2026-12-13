// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact device namespace components, qualified lookup and hostile input.

#[path = "support/create_device_namespaces.rs"]
mod support;

use codec_cbor::general::{Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    DeviceElementsIter, DeviceNameSpacesBytes, DeviceNamespace, DeviceNamespacesErrorReason,
    DeviceNamespacesIter, DeviceSignedElement, ElementIdentifier, ErrorReason, IsoEncodingProfile,
    Namespace, ReaderError, SensitiveBytes, Tag24ErrorReason, WireErrorReason,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::{TestError, collection, failure, wrap};

assert_not_impl_any!(DeviceNameSpacesBytes<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(DeviceNamespace<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(DeviceSignedElement<'static>: Clone, Copy, core::fmt::Display);
assert_impl_all!(DeviceSignedElement<'static>: zeroize::ZeroizeOnDrop);
assert_not_impl_any!(DeviceElementsIter<'static>: Clone, Copy, core::fmt::Debug);
assert_not_impl_any!(DeviceNamespacesIter<'static>: Clone, Copy, core::fmt::Debug);

const PROFILES: [IsoEncodingProfile; 2] = [
    IsoEncodingProfile::Iso2021,
    IsoEncodingProfile::Edition2Draft,
];
const EMPTY: &[u8] = b"\xd8\x18\x41\xa0";
const GOLDEN: &[u8] = b"\xd8\x18\x4a\xa1\x61n\xa2\x61x\xf4\x61y\xf6";

#[test]
fn empty_component_is_present_and_keeps_its_entire_authentication_input() -> Result<(), TestError> {
    for profile in PROFILES {
        let view = DeviceNameSpacesBytes::parse::<4>(EMPTY, profile)?;
        assert_eq!(view.namespace_count(), 0);
        assert_eq!(view.element_count(), 0);
        assert_eq!(view.as_encoded(), EMPTY);
        assert_eq!(view.as_payload(), &[0xa0]);
        assert_eq!(view.as_encoded().as_ptr(), EMPTY.as_ptr());
        assert_eq!(view.as_payload().as_ptr(), EMPTY[3..].as_ptr());
        assert_eq!(view.namespaces()?.count(), 0);
        assert!(view.find_namespace(&Namespace::new("missing")?)?.is_none());
    }
    let encoded = collection(&[])?;
    assert_eq!(encoded.as_bytes(), EMPTY);
    Ok(())
}

#[test]
fn known_wire_distinguishes_false_null_and_absence_with_original_spans() -> Result<(), TestError> {
    let owner = SensitiveBytes::<1024>::copy_from_slice(GOLDEN)?;
    for profile in PROFILES {
        let view = DeviceNameSpacesBytes::parse::<1024>(owner.as_slice(), profile)?;
        assert_eq!(view.namespace_count(), 1);
        assert_eq!(view.element_count(), 2);
        assert_eq!(view.profile(), profile);
        let namespace = view
            .find_namespace(&Namespace::new("n")?)?
            .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
        assert_eq!(namespace.element_count(), 2);
        assert_eq!(
            namespace.name().as_str().as_ptr(),
            owner.as_slice()[5..].as_ptr()
        );
        assert_eq!(
            namespace.as_encoded_elements().as_ptr(),
            owner.as_slice()[6..].as_ptr()
        );
        for (name, value, offset) in [("x", &[0xf4][..], 9), ("y", &[0xf6][..], 12)] {
            let found = namespace
                .find_element(&ElementIdentifier::new(name)?)?
                .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
            assert_eq!(found.value_cbor(), value);
            assert_eq!(
                found.value_cbor().as_ptr(),
                owner.as_slice()[offset..].as_ptr()
            );
        }
        assert!(
            namespace
                .find_element(&ElementIdentifier::new("missing")?)?
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn original_namespace_element_and_nested_value_order_are_retained() -> Result<(), TestError> {
    let first = [
        MapEntry::new(ValueRef::Text("z"), ValueRef::Null),
        MapEntry::new(ValueRef::Text("a"), ValueRef::Bool(true)),
    ];
    let second = [MapEntry::new(
        ValueRef::Text("x"),
        ValueRef::Bytes(&[0xff, 0xff]),
    )];
    let input = collection(&[("z", &first), ("a", &second)])?;
    let view = DeviceNameSpacesBytes::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let names: Result<Vec<_>, ReaderError> = view
        .namespaces()?
        .map(|ns| Ok(ns?.name().as_str()))
        .collect();
    assert_eq!(names?, ["z", "a"]);
    let namespace = view
        .find_namespace(&Namespace::new("z")?)?
        .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
    let ids: Result<Vec<_>, ReaderError> = namespace
        .elements()?
        .map(|element| Ok(element?.identifier().as_str()))
        .collect();
    assert_eq!(ids?, ["z", "a"]);
    let payload = b"\xa1\x61n\xa1\x61x\xa2\x61z\x00\x61a\x01";
    let input = wrap(payload)?;
    let view =
        DeviceNameSpacesBytes::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Edition2Draft)?;
    let namespace = view
        .find_namespace(&Namespace::new("n")?)?
        .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
    assert_eq!(
        namespace
            .find_element(&ElementIdentifier::new("x")?)?
            .ok_or(DeviceNamespacesErrorReason::EmptyElements)?
            .value_cbor(),
        b"\xa2\x61z\x00\x61a\x01"
    );
    Ok(())
}

#[test]
fn equal_element_names_in_different_namespaces_never_merge() -> Result<(), TestError> {
    let first = [MapEntry::new(ValueRef::Text("x"), ValueRef::Bool(false))];
    let second = [MapEntry::new(ValueRef::Text("x"), ValueRef::Bool(true))];
    let input = collection(&[("a", &first), ("b", &second)])?;
    let view = DeviceNameSpacesBytes::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    for (name, expected) in [("a", &[0xf4][..]), ("b", &[0xf5][..])] {
        let namespace = view
            .find_namespace(&Namespace::new(name)?)?
            .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
        let element = namespace
            .find_element(&ElementIdentifier::new("x")?)?
            .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
        assert_eq!(element.value_cbor(), expected);
        assert!(
            namespace
                .find_element(&ElementIdentifier::new("X")?)?
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn wrapper_shape_and_caller_byte_limit_fail_before_embedded_schema() {
    for (input, reason) in [
        (
            &[0xa0][..],
            ErrorReason::Tag24(Tag24ErrorReason::UnexpectedTag),
        ),
        (
            &[0xf6][..],
            ErrorReason::Tag24(Tag24ErrorReason::UnexpectedTag),
        ),
        (
            &[0xd8, 23, 0x41, 0xa0][..],
            ErrorReason::Tag24(Tag24ErrorReason::UnexpectedTag),
        ),
        (
            &[0xd8, 24, 0xa0][..],
            ErrorReason::Tag24(Tag24ErrorReason::ExpectedByteString),
        ),
        (
            &[0xd8, 24, 0x41][..],
            ErrorReason::Tag24(Tag24ErrorReason::Truncated),
        ),
        (
            &[0xd8, 24, 0x41, 0xa0, 0][..],
            ErrorReason::Tag24(Tag24ErrorReason::TrailingData),
        ),
    ] {
        for profile in PROFILES {
            assert_eq!(failure(input, profile), Some(reason));
        }
    }
    assert_eq!(
        DeviceNameSpacesBytes::parse::<0>(EMPTY, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
}

#[test]
fn inner_schema_keys_and_nonempty_namespace_rules_have_fixed_errors() -> Result<(), TestError> {
    for (payload, reason) in [
        (
            &[0x80][..],
            ErrorReason::DeviceNamespaces(DeviceNamespacesErrorReason::ExpectedMap),
        ),
        (
            &[0xa1, 0, 0xa1, 0x61, b'x', 0][..],
            ErrorReason::DeviceNamespaces(DeviceNamespacesErrorReason::ExpectedNamespaceKey),
        ),
        (
            &[0xa1, 0x61, b'n', 0x80][..],
            ErrorReason::DeviceNamespaces(DeviceNamespacesErrorReason::ExpectedElementMap),
        ),
        (
            &[0xa1, 0x61, b'n', 0xa0][..],
            ErrorReason::DeviceNamespaces(DeviceNamespacesErrorReason::EmptyElements),
        ),
        (
            &[0xa1, 0x61, b'n', 0xa1, 0, 0][..],
            ErrorReason::DeviceNamespaces(DeviceNamespacesErrorReason::ExpectedElementKey),
        ),
        (
            &[0xa1, 0x60, 0xa1, 0x61, b'x', 0][..],
            ErrorReason::EmptyIdentifier,
        ),
        (
            &[0xa1, 0x61, b'n', 0xa1, 0x60, 0][..],
            ErrorReason::EmptyIdentifier,
        ),
        (
            &[0xa1, 0x61, b'n', 0xa1, 0x61, 0xff, 0][..],
            ErrorReason::Wire(WireErrorReason::InvalidText),
        ),
        (
            &[0xa1][..],
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
    ] {
        let input = wrap(payload)?;
        for profile in PROFILES {
            assert_eq!(failure(input.as_bytes(), profile), Some(reason));
        }
    }
    Ok(())
}

#[test]
fn generic_duplicates_in_namespaces_elements_and_nested_values_are_rejected()
-> Result<(), TestError> {
    for payload in [
        b"\xa2\x61n\xa1\x61x\x00\x61n\xa1\x61y\x01".as_slice(),
        b"\xa1\x61n\xa2\x61x\x00\x61x\x01".as_slice(),
        b"\xa1\x61n\xa1\x61x\xa2\x00\xf4\x00\xf5".as_slice(),
    ] {
        let input = wrap(payload)?;
        for profile in PROFILES {
            assert_eq!(
                failure(input.as_bytes(), profile),
                Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
            );
        }
    }
    Ok(())
}

#[test]
fn wide_wrapper_and_value_tag_float_widths_are_selected_explicitly() -> Result<(), TestError> {
    let wide_wrapper = b"\xd9\x00\x18\x41\xa0";
    assert_eq!(
        DeviceNameSpacesBytes::parse::<16>(wide_wrapper, IsoEncodingProfile::Iso2021)?.as_encoded(),
        wide_wrapper
    );
    assert_eq!(
        failure(wide_wrapper, IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    for payload in [
        b"\xa1\x61n\xa1\x61x\xd9\x00\x18\x41\xf6".as_slice(),
        b"\xa1\x61n\xa1\x61x\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00".as_slice(),
    ] {
        let input = wrap(payload)?;
        assert_eq!(failure(input.as_bytes(), IsoEncodingProfile::Iso2021), None);
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Edition2Draft),
            Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
        );
    }
    Ok(())
}

#[test]
fn nonminimum_lengths_indefinite_and_trailing_embedded_bytes_fail_both_profiles()
-> Result<(), TestError> {
    for payload in [
        b"\xb8\x00".as_slice(),
        b"\xbf\xff".as_slice(),
        b"\xa1\x78\x01n\xa1\x61x\x00".as_slice(),
    ] {
        let input = wrap(payload)?;
        for profile in PROFILES {
            assert_eq!(
                failure(input.as_bytes(), profile),
                Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
            );
        }
    }
    let input = wrap(&[0xa0, 0])?;
    for profile in PROFILES {
        assert_eq!(
            failure(input.as_bytes(), profile),
            Some(ErrorReason::Wire(WireErrorReason::MalformedCbor))
        );
    }
    Ok(())
}

#[test]
fn arbitrary_byte_strings_stay_opaque_and_borrowed_values_outlive_temporary_views()
-> Result<(), TestError> {
    let elements = [MapEntry::new(
        ValueRef::Text("x"),
        ValueRef::Bytes(&[0xff, 0, 0xff]),
    )];
    let input = collection(&[("n", &elements)])?;
    let value = {
        let view =
            DeviceNameSpacesBytes::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
        let namespace = view
            .find_namespace(&Namespace::new("n")?)?
            .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
        namespace
            .find_element(&ElementIdentifier::new("x")?)?
            .ok_or(DeviceNamespacesErrorReason::EmptyElements)?
            .value_cbor()
    };
    assert_eq!(value, &[0x43, 0xff, 0, 0xff]);
    Ok(())
}

#[test]
fn malformed_depth_is_rejected_inside_arbitrary_element_values() -> Result<(), TestError> {
    let mut payload = b"\xa1\x61n\xa1\x61x".to_vec();
    payload.extend_from_slice(&[0x81; 18]);
    payload.push(0);
    let input = wrap(&payload)?;
    for profile in PROFILES {
        assert_eq!(
            failure(input.as_bytes(), profile),
            Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
        );
    }
    Ok(())
}

#[test]
fn unicode_identity_and_all_value_diagnostics_are_exact_and_redacted() -> Result<(), TestError> {
    let elements = [MapEntry::new(
        ValueRef::Text("private-sentinel"),
        ValueRef::Null,
    )];
    let input = collection(&[("é", &elements), ("e\u{301}", &elements)])?;
    let view = DeviceNameSpacesBytes::parse::<1024>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(format!("{view:?}"), "DeviceNameSpacesBytes(REDACTED)");
    for name in ["é", "e\u{301}"] {
        let namespace = view
            .find_namespace(&Namespace::new(name)?)?
            .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
        assert_eq!(namespace.name().as_str(), name);
        assert_eq!(format!("{namespace:?}"), "DeviceNamespace(REDACTED)");
        let element = namespace
            .find_element(&ElementIdentifier::new("private-sentinel")?)?
            .ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
        assert_eq!(format!("{element:?}"), "DeviceSignedElement(REDACTED)");
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn arbitrary_synthetic_value_bytes_and_names_keep_exact_qualified_identity(name in "[a-zA-Z0-9_]{1,32}",value in proptest::collection::vec(any::<u8>(),0..128)) {
        let expected=encode(&ValueRef::Bytes(&value),Profile::preferred(),Limits::default())?;
        let entries=[MapEntry::new(ValueRef::Text(&name),ValueRef::Bytes(&value))];
        let input=collection(&[("n",&entries)])?;
        for profile in PROFILES {
            let view=DeviceNameSpacesBytes::parse::<1024>(input.as_bytes(),profile)?;
            let ns=view.find_namespace(&Namespace::new("n")?)?.ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
            let found=ns.find_element(&ElementIdentifier::new(&name)?)?.ok_or(DeviceNamespacesErrorReason::EmptyElements)?;
            prop_assert_eq!(found.identifier().as_str(),name.as_str());
            prop_assert_eq!(found.value_cbor(),expected.as_bytes());
        }
    }
}
