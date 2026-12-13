// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response status, optional fields and explicit unsupported draft content.

#[path = "support/create_response.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceAuthenticationKind, ErrorReason, IsoEncodingProfile, ReaderError, ResponseDocument,
    ResponseField, ResponseStatus, ResponseWireErrorReason, UnverifiedDeviceResponse,
    WireErrorReason,
};
use static_assertions::assert_not_impl_any;
use support::{TestError, document, encoded, response};
assert_not_impl_any!(UnverifiedDeviceResponse<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(ResponseDocument<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn status_only_and_document_reports_preserve_absence_without_acceptance() -> Result<(), TestError> {
    let error = [MapEntry::new(ValueRef::Text("doc"), ValueRef::Unsigned(0))];
    let reports = [ValueRef::Map(&error)];
    for (status, kind) in [
        (0, ResponseStatus::NormalProcessing),
        (10, ResponseStatus::GeneralError),
        (11, ResponseStatus::CborDecodingError),
        (12, ResponseStatus::CborValidationError),
    ] {
        let input = response(
            "1.77",
            status,
            None,
            Some(MapEntry::new(
                ValueRef::Text("documentErrors"),
                ValueRef::Array(&reports),
            )),
        )?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let view = UnverifiedDeviceResponse::parse::<4096>(input.as_bytes(), profile)?;
            assert_eq!(view.status(), kind);
            assert_eq!(view.status().code(), status);
            assert_eq!(view.document_count(), 0);
            assert!(view.documents()?.is_none());
            assert!(view.document_at(usize::MAX)?.is_none());
            assert_eq!(view.version().as_str(), "1.77");
            assert_eq!(view.as_encoded().as_ptr(), input.as_bytes().as_ptr());
            assert_eq!(view.document_errors().map(|e| e.entry_count()), Some(1));
            assert_eq!(format!("{view:?}"), "UnverifiedDeviceResponse(REDACTED)");
        }
    }
    Ok(())
}
#[test]
fn documents_retain_parent_position_repeated_types_and_both_mechanisms() -> Result<(), TestError> {
    let a = document("deviceSignature", "doc", None, None)?;
    let b = document("deviceMac", "doc", None, None)?;
    let input = response("1.0", 0, Some(&[a.as_bytes(), b.as_bytes()]), None)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = UnverifiedDeviceResponse::parse::<4096>(input.as_bytes(), profile)?;
        assert_eq!(view.document_count(), 2);
        assert!(view.document_errors().is_none());
        for (position, kind) in [
            (0, DeviceAuthenticationKind::Signature),
            (1, DeviceAuthenticationKind::Mac),
        ] {
            let doc = view.document_at(position)?.ok_or(TestError::MissingView)?;
            assert!(core::ptr::eq(doc.response(), &view));
            assert_eq!(doc.position(), position);
            assert_eq!(doc.document_type().as_str(), "doc");
            assert_eq!(doc.device_signed().authentication().kind(), kind);
            assert!(doc.issuer_signed().namespaces().is_none());
            assert_eq!(doc.device_signed().namespaces().namespace_count(), 0);
            for span in [
                doc.as_encoded(),
                doc.issuer_signed().as_encoded(),
                doc.issuer_signed().unverified_issuer_auth_cbor(),
                doc.device_signed().as_encoded(),
                doc.device_signed().authentication().as_encoded(),
                doc.device_signed().authentication().unverified_cose_array(),
                doc.device_signed().namespaces().as_encoded(),
            ] {
                assert!(
                    input
                        .as_bytes()
                        .windows(span.len())
                        .any(|w| core::ptr::eq(w, span))
                );
            }
            assert_eq!(format!("{doc:?}"), "ResponseDocument(REDACTED)");
        }
        assert!(view.document_at(2)?.is_none());
    }
    Ok(())
}
#[test]
fn nonzero_status_excludes_every_known_document_carrier_by_presence() -> Result<(), TestError> {
    for status in [10, 11, 12] {
        for field in ["documents", "zkDocuments", "encryptedDocuments"] {
            for value in [ValueRef::Null, ValueRef::Array(&[])] {
                let input = response(
                    "1.0",
                    status,
                    None,
                    Some(MapEntry::new(ValueRef::Text(field), value)),
                )?;
                assert_eq!(
                    failure(input.as_bytes(), IsoEncodingProfile::Edition2Draft),
                    Some(ErrorReason::ResponseWire(
                        ResponseWireErrorReason::DocumentsWithErrorStatus
                    ))
                );
            }
        }
    }
    Ok(())
}
#[test]
fn draft_alternate_document_carriers_are_never_silently_ignored() -> Result<(), TestError> {
    for (field, reason) in [
        (
            "zkDocuments",
            ResponseWireErrorReason::UnsupportedZkDocuments,
        ),
        (
            "encryptedDocuments",
            ResponseWireErrorReason::UnsupportedEncryptedDocuments,
        ),
    ] {
        let input = response(
            "1.0",
            0,
            None,
            Some(MapEntry::new(ValueRef::Text(field), ValueRef::Array(&[]))),
        )?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Edition2Draft),
            Some(ErrorReason::ResponseWire(reason))
        );
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(ErrorReason::ResponseWire(
                ResponseWireErrorReason::UnexpectedField(ResponseField::Response)
            ))
        );
    }
    Ok(())
}
#[test]
fn required_type_status_and_present_empty_document_rules_are_fixed() -> Result<(), TestError> {
    for (input, reason) in [
        (
            &b"\xa1\x66status\x00"[..],
            ResponseWireErrorReason::MissingField(ResponseField::Version),
        ),
        (
            &b"\xa1\x67version\x631.0"[..],
            ResponseWireErrorReason::MissingField(ResponseField::Status),
        ),
        (
            &b"\xa2\x67version\x631.0\x66status\x20"[..],
            ResponseWireErrorReason::InvalidStatus,
        ),
        (
            &b"\xa2\x67version\x631.0\x66status\x01"[..],
            ResponseWireErrorReason::InvalidStatus,
        ),
        (
            &b"\x80"[..],
            ResponseWireErrorReason::ExpectedMap(ResponseField::Response),
        ),
    ] {
        assert_eq!(
            failure(input, IsoEncodingProfile::Iso2021),
            Some(ErrorReason::ResponseWire(reason))
        );
    }
    let input = response("1.0", 0, Some(&[]), None)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::EmptyDocuments
        ))
    );
    let input = encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(u64::MAX)),
    ]))?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::InvalidStatus
        ))
    );
    Ok(())
}
#[test]
fn rfu_duplicate_and_untyped_field_labels_have_explicit_dispositions() -> Result<(), TestError> {
    let input = response(
        "1.0",
        0,
        None,
        Some(MapEntry::new(
            ValueRef::Text("future"),
            ValueRef::Bool(false),
        )),
    )?;
    assert!(
        UnverifiedDeviceResponse::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft
        )
        .is_ok()
    );
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::UnexpectedField(ResponseField::Response)
        ))
    );
    assert_eq!(
        failure(
            b"\xa2\x66status\x00\x66status\x0a",
            IsoEncodingProfile::Iso2021
        ),
        Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
    );
    assert_eq!(
        failure(b"\xa1\x00\xf6", IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::ExpectedTextKey
        ))
    );
    Ok(())
}
fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    UnverifiedDeviceResponse::parse::<1048576>(input, profile)
        .err()
        .map(ReaderError::reason)
}
