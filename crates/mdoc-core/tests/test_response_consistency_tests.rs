// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-signed draft identity and local returned/error consistency regressions.

#[path = "support/create_response.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, ReaderError, ResponseWireErrorReason, UnverifiedDeviceResponse,
};
use support::{TestError, document, encoded, response};

fn custom_document(
    issuer_returned: bool,
    device_returned: bool,
    device_namespace: &str,
    report_namespace: Option<&str>,
) -> Result<codec_cbor::general::EncodedCbor, TestError> {
    let fields = [
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
        MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text("x")),
        MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Bool(true)),
    ];
    let item = encoded(&ValueRef::Map(&fields))?;
    let bytes = ValueRef::Bytes(item.as_bytes());
    let items = [ValueRef::Tag(24, &bytes)];
    let issuer_ns = [MapEntry::new(ValueRef::Text("n"), ValueRef::Array(&items))];
    let mut issuer = vec![MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Array(&[]),
    )];
    if issuer_returned {
        issuer.push(MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Map(&issuer_ns),
        ));
    }
    let returned = [MapEntry::new(ValueRef::Text("x"), ValueRef::Bool(false))];
    let device_ns = [MapEntry::new(
        ValueRef::Text(device_namespace),
        ValueRef::Map(&returned),
    )];
    let ns = encoded(&ValueRef::Map(if device_returned {
        &device_ns
    } else {
        &[]
    }))?;
    let ns_bytes = ValueRef::Bytes(ns.as_bytes());
    let auth = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Array(&[]),
    )];
    let device = [
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Tag(24, &ns_bytes)),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&auth)),
    ];
    let reports = [MapEntry::new(ValueRef::Text("x"), ValueRef::Unsigned(0))];
    let report_name = report_namespace.unwrap_or("unused");
    let error_ns = [MapEntry::new(
        ValueRef::Text(report_name),
        ValueRef::Map(&reports),
    )];
    let mut doc = vec![
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text("doc")),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Map(&issuer)),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&device)),
    ];
    if report_namespace.is_some() {
        doc.push(MapEntry::new(
            ValueRef::Text("errors"),
            ValueRef::Map(&error_ns),
        ));
    }
    encoded(&ValueRef::Map(&doc))
}
#[test]
fn draft_rejects_a_qualified_element_in_both_signed_sources() -> Result<(), TestError> {
    let base = document("deviceSignature", "doc", None, None)?;
    let root = response("1.0", 0, Some(&[base.as_bytes()]), None)?;
    let view =
        UnverifiedDeviceResponse::parse::<4096>(root.as_bytes(), IsoEncodingProfile::Iso2021)?;
    view.document_at(0)?.ok_or(TestError::MissingView)?;
    let doc = custom_document(true, true, "n", None)?;
    let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
    assert!(
        UnverifiedDeviceResponse::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .is_ok()
    );
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::DuplicateSignedElement
        ))
    );
    let doc = custom_document(true, true, "other", None)?;
    let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
    assert!(
        UnverifiedDeviceResponse::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft
        )
        .is_ok()
    );
    Ok(())
}
#[test]
fn returned_error_conflicts_are_local_qualified_hardening_for_each_source() -> Result<(), TestError>
{
    for (issuer, device) in [(true, false), (false, true)] {
        let doc = custom_document(issuer, device, "n", Some("n"))?;
        let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            assert_eq!(
                failure(input.as_bytes(), profile),
                Some(ErrorReason::ResponseWire(
                    ResponseWireErrorReason::ReturnedElementReportedError
                ))
            );
        }
        let doc = custom_document(issuer, device, "n", Some("different"))?;
        let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
        assert!(
            UnverifiedDeviceResponse::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Edition2Draft
            )
            .is_ok()
        );
    }
    Ok(())
}
fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    UnverifiedDeviceResponse::parse::<1048576>(input, profile)
        .err()
        .map(ReaderError::reason)
}
