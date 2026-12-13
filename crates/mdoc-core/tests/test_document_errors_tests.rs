// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Document-error array order, exact cardinality and peer-report semantics.

#[path = "support/create_response_errors.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DataHandlingErrorKind, DocumentErrorEntry, DocumentErrors, ErrorReason, IsoEncodingProfile,
    ReaderError, ResponseErrorReason, WireErrorReason,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::{TestError, encoded};
use zeroize::ZeroizeOnDrop;
assert_impl_all!(DocumentErrorEntry<'static>:ZeroizeOnDrop);
assert_not_impl_any!(DocumentErrors<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(DocumentErrorEntry<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn repeated_document_types_retain_original_order_and_distinct_codes() -> Result<(), TestError> {
    let a = [MapEntry::new(ValueRef::Text("doc"), ValueRef::Unsigned(0))];
    let b = [MapEntry::new(
        ValueRef::Text("doc"),
        ValueRef::Negative(u64::MAX),
    )];
    let array = [ValueRef::Map(&a), ValueRef::Map(&b)];
    let input = encoded(&ValueRef::Array(&array))?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let reports = DocumentErrors::parse::<1024>(input.as_bytes(), profile)?;
        assert_eq!(reports.entry_count(), 2);
        assert_eq!(reports.as_encoded().as_ptr(), input.as_bytes().as_ptr());
        for (entry, kind) in reports.entries()?.zip([
            DataHandlingErrorKind::NotReturned,
            DataHandlingErrorKind::ApplicationSpecific,
        ]) {
            let entry = entry?;
            assert_eq!(entry.document_type().as_str(), "doc");
            assert_eq!(entry.code().kind(), kind);
            for span in [
                entry.as_encoded(),
                entry.document_type().as_str().as_bytes(),
                entry.code().as_encoded(),
            ] {
                assert!(
                    input
                        .as_bytes()
                        .windows(span.len())
                        .any(|w| core::ptr::eq(w, span))
                );
            }
            assert_eq!(format!("{entry:?}"), "DocumentErrorEntry(REDACTED)");
        }
        assert_eq!(format!("{reports:?}"), "DocumentErrors(REDACTED)");
    }
    Ok(())
}
#[test]
fn array_and_exact_single_pair_schema_failures_are_fixed() {
    for (input, reason) in [
        (&b"\xa0"[..], ResponseErrorReason::ExpectedDocumentArray),
        (&b"\x80"[..], ResponseErrorReason::EmptyDocumentArray),
        (&b"\x81\xf6"[..], ResponseErrorReason::ExpectedDocumentMap),
        (
            &b"\x81\xa0"[..],
            ResponseErrorReason::ExpectedSingleDocumentError,
        ),
        (
            &b"\x81\xa2\x61a\x00\x61b\x00"[..],
            ResponseErrorReason::ExpectedSingleDocumentError,
        ),
        (
            &b"\x81\xa1\x00\x00"[..],
            ResponseErrorReason::ExpectedDocumentTypeText,
        ),
        (
            &b"\x81\xa1\x61d\xf4"[..],
            ResponseErrorReason::ExpectedErrorCodeInteger,
        ),
    ] {
        assert_eq!(failure(input), Some(ErrorReason::ResponseErrors(reason)));
    }
}
#[test]
fn duplicate_keys_invalid_identifiers_and_trailing_data_reject() {
    assert_eq!(
        failure(b"\x81\xa2\x61d\x00\x61d\x20"),
        Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
    );
    assert_eq!(
        failure(b"\x81\xa1\x60\x00"),
        Some(ErrorReason::EmptyIdentifier)
    );
    assert_eq!(
        failure(b"\x81\xa1\x61\xff\x00"),
        Some(ErrorReason::Wire(WireErrorReason::InvalidText))
    );
    assert_eq!(
        failure(b"\x81\xa1\x61d\x00\xf6"),
        Some(ErrorReason::Wire(WireErrorReason::MalformedCbor))
    );
}
fn failure(input: &[u8]) -> Option<ErrorReason> {
    DocumentErrors::parse::<65536>(input, IsoEncodingProfile::Iso2021)
        .err()
        .map(ReaderError::reason)
}
