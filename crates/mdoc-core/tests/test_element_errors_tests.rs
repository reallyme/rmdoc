// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Namespace-qualified peer element errors preserve missing versus code zero.

#[path = "support/create_response_errors.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DataHandlingErrorKind, ElementErrorEntry, ElementErrors, ElementIdentifier, ErrorReason,
    IsoEncodingProfile, Namespace, ReaderError, ResponseErrorReason, WireErrorReason,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::{TestError, encoded};
use zeroize::ZeroizeOnDrop;
assert_impl_all!(ElementErrorEntry<'static>:ZeroizeOnDrop);
assert_not_impl_any!(ElementErrors<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(ElementErrorEntry<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn identical_element_names_in_different_namespaces_cannot_supply_each_others_code()
-> Result<(), TestError> {
    let a = [MapEntry::new(ValueRef::Text("x"), ValueRef::Unsigned(0))];
    let b = [MapEntry::new(ValueRef::Text("x"), ValueRef::Negative(0))];
    let input = encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("b"), ValueRef::Map(&b)),
        MapEntry::new(ValueRef::Text("a"), ValueRef::Map(&a)),
    ]))?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let errors = ElementErrors::parse::<1024>(input.as_bytes(), profile)?;
        assert_eq!(errors.namespace_count(), 2);
        assert_eq!(errors.entry_count(), 2);
        let element = ElementIdentifier::new("x")?;
        assert_eq!(
            errors
                .find_error(&Namespace::new("a")?, &element)?
                .map(|c| c.kind()),
            Some(DataHandlingErrorKind::NotReturned)
        );
        assert_eq!(
            errors
                .find_error(&Namespace::new("b")?, &element)?
                .map(|c| c.kind()),
            Some(DataHandlingErrorKind::ApplicationSpecific)
        );
        assert!(
            errors
                .find_error(&Namespace::new("missing")?, &element)?
                .is_none()
        );
        assert!(
            errors
                .find_error(&Namespace::new("a")?, &ElementIdentifier::new("absent")?)?
                .is_none()
        );
        for (namespace, name) in errors.namespaces()?.zip(["b", "a"]) {
            let namespace = namespace?;
            assert_eq!(namespace.name().as_str(), name);
            assert_eq!(namespace.entry_count(), 1);
            for entry in namespace.entries()? {
                let entry = entry?;
                for span in [
                    namespace.as_encoded_errors(),
                    namespace.name().as_str().as_bytes(),
                    entry.identifier().as_str().as_bytes(),
                    entry.code().as_encoded(),
                ] {
                    assert!(
                        input
                            .as_bytes()
                            .windows(span.len())
                            .any(|w| core::ptr::eq(w, span))
                    );
                }
                assert_eq!(format!("{entry:?}"), "ElementErrorEntry(REDACTED)");
            }
            assert_eq!(format!("{namespace:?}"), "ElementErrorNamespace(REDACTED)");
        }
        assert_eq!(format!("{errors:?}"), "ElementErrors(REDACTED)");
    }
    Ok(())
}
#[test]
fn empty_wrong_typed_and_null_report_components_are_rejected() {
    for (input, reason) in [
        (&b"\x80"[..], ResponseErrorReason::ExpectedElementErrorMap),
        (&b"\xa0"[..], ResponseErrorReason::EmptyElementErrorMap),
        (
            &b"\xa1\x00\xa1\x61x\x00"[..],
            ResponseErrorReason::ExpectedNamespaceText,
        ),
        (
            &b"\xa1\x61n\xf6"[..],
            ResponseErrorReason::ExpectedErrorItemsMap,
        ),
        (
            &b"\xa1\x61n\xa0"[..],
            ResponseErrorReason::EmptyErrorItemsMap,
        ),
        (
            &b"\xa1\x61n\xa1\x00\x00"[..],
            ResponseErrorReason::ExpectedElementText,
        ),
        (
            &b"\xa1\x61n\xa1\x61x\xf6"[..],
            ResponseErrorReason::ExpectedErrorCodeInteger,
        ),
    ] {
        assert_eq!(failure(input), Some(ErrorReason::ResponseErrors(reason)));
    }
}
#[test]
fn equivalent_map_keys_and_empty_identifiers_do_not_produce_lookup_results() {
    for input in [
        &b"\xa2\x61n\xa1\x61x\x00\x61n\xa1\x61y\x00"[..],
        b"\xa1\x61n\xa2\x61x\x00\x61x\x20",
    ] {
        assert_eq!(
            failure(input),
            Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
        );
    }
    for input in [&b"\xa1\x60\xa1\x61x\x00"[..], b"\xa1\x61n\xa1\x60\x00"] {
        assert_eq!(failure(input), Some(ErrorReason::EmptyIdentifier));
    }
}
fn failure(input: &[u8]) -> Option<ErrorReason> {
    ElementErrors::parse::<65536>(input, IsoEncodingProfile::Iso2021)
        .err()
        .map(ReaderError::reason)
}
