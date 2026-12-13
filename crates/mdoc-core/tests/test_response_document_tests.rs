// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Plain document fields, authentication choice and namespace/report integration.

#[path = "support/create_response.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, IssuerNamespacesErrorReason, ReaderError, ResponseField,
    ResponseWireErrorReason, UnverifiedDeviceResponse,
};
use support::{TestError, document, encoded, response};

#[test]
fn each_document_field_is_required_and_later_failure_prevents_a_response_view()
-> Result<(), TestError> {
    let good = document("deviceSignature", "doc", None, None)?;
    for (name, field) in [
        ("docType", ResponseField::DocType),
        ("issuerSigned", ResponseField::IssuerSigned),
        ("deviceSigned", ResponseField::DeviceSigned),
    ] {
        let bad = document("deviceMac", "doc", Some(name), None)?;
        let input = response("1.0", 0, Some(&[good.as_bytes(), bad.as_bytes()]), None)?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(ErrorReason::ResponseWire(
                ResponseWireErrorReason::MissingField(field)
            ))
        );
    }
    Ok(())
}

#[test]
fn required_issuer_auth_and_device_namespace_auth_fields_are_checked() -> Result<(), TestError> {
    let namespaces = ValueRef::Bytes(b"\xa0");
    let auth = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Array(&[]),
    )];
    let only_auth = [MapEntry::new(
        ValueRef::Text("deviceAuth"),
        ValueRef::Map(&auth),
    )];
    let only_namespaces = [MapEntry::new(
        ValueRef::Text("nameSpaces"),
        ValueRef::Tag(24, &namespaces),
    )];
    for (name, value, field) in [
        (
            "issuerSigned",
            ValueRef::Map(&[]),
            ResponseField::IssuerAuth,
        ),
        (
            "deviceSigned",
            ValueRef::Map(&only_auth),
            ResponseField::NameSpaces,
        ),
        (
            "deviceSigned",
            ValueRef::Map(&only_namespaces),
            ResponseField::DeviceAuth,
        ),
    ] {
        let doc = document(
            "deviceSignature",
            "doc",
            Some(name),
            Some(MapEntry::new(ValueRef::Text(name), value)),
        )?;
        let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(ErrorReason::ResponseWire(
                ResponseWireErrorReason::MissingField(field)
            ))
        );
    }
    Ok(())
}

#[test]
fn signature_and_mac_are_exclusive_and_rfu_fields_supply_no_authentication() -> Result<(), TestError>
{
    let bytes = ValueRef::Bytes(b"\xa0");
    let both = [
        MapEntry::new(ValueRef::Text("deviceSignature"), ValueRef::Array(&[])),
        MapEntry::new(ValueRef::Text("deviceMac"), ValueRef::Array(&[])),
    ];
    let unused_mac_present = [
        MapEntry::new(ValueRef::Text("deviceSignature"), ValueRef::Array(&[])),
        MapEntry::new(ValueRef::Text("deviceMac"), ValueRef::Undefined),
    ];
    for auth in [
        ValueRef::Map(&both),
        ValueRef::Map(&unused_mac_present),
        ValueRef::Map(&[]),
    ] {
        let device = [
            MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Tag(24, &bytes)),
            MapEntry::new(ValueRef::Text("deviceAuth"), auth),
        ];
        let doc = document(
            "deviceSignature",
            "doc",
            Some("deviceSigned"),
            Some(MapEntry::new(
                ValueRef::Text("deviceSigned"),
                ValueRef::Map(&device),
            )),
        )?;
        let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            assert_eq!(
                failure(input.as_bytes(), profile),
                Some(ErrorReason::ResponseWire(
                    ResponseWireErrorReason::InvalidDeviceAuthChoice
                ))
            );
        }
    }
    let future = document("future", "doc", None, None)?;
    let input = response("1.0", 0, Some(&[future.as_bytes()]), None)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::InvalidDeviceAuthChoice
        ))
    );
    Ok(())
}

#[test]
fn cose_arrays_are_opaque_unverified_and_must_be_untagged() -> Result<(), TestError> {
    let issuer = [MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Array(&[]),
    )];
    let doc = document(
        "deviceSignature",
        "doc",
        Some("issuerSigned"),
        Some(MapEntry::new(
            ValueRef::Text("issuerSigned"),
            ValueRef::Map(&issuer),
        )),
    )?;
    let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
    let view =
        UnverifiedDeviceResponse::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = view.document_at(0)?.ok_or(TestError::MissingView)?;
    assert_eq!(doc.issuer_signed().unverified_issuer_auth_cbor(), b"\x80");
    let empty = ValueRef::Array(&[]);
    let tagged = [MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Tag(18, &empty),
    )];
    let doc = document(
        "deviceSignature",
        "doc",
        Some("issuerSigned"),
        Some(MapEntry::new(
            ValueRef::Text("issuerSigned"),
            ValueRef::Map(&tagged),
        )),
    )?;
    let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::ExpectedArray(ResponseField::IssuerAuth)
        ))
    );
    Ok(())
}

#[test]
fn document_element_errors_and_issuer_namespaces_use_existing_exact_models() -> Result<(), TestError>
{
    let errors = [MapEntry::new(ValueRef::Text("x"), ValueRef::Unsigned(0))];
    let namespaces = [MapEntry::new(ValueRef::Text("n"), ValueRef::Map(&errors))];
    let doc = document(
        "deviceMac",
        "doc",
        None,
        Some(MapEntry::new(
            ValueRef::Text("errors"),
            ValueRef::Map(&namespaces),
        )),
    )?;
    let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
    let view =
        UnverifiedDeviceResponse::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = view.document_at(0)?.ok_or(TestError::MissingView)?;
    let errors = doc.errors().ok_or(TestError::MissingView)?;
    assert_eq!(errors.entry_count(), 1);
    assert!(
        input
            .as_bytes()
            .windows(errors.as_encoded().len())
            .any(|w| core::ptr::eq(w, errors.as_encoded()))
    );
    // Present issuer namespaces use their nonempty schema; an empty map cannot
    // be normalized to the allowed absence of issuer-returned items.
    let issuer = [
        MapEntry::new(ValueRef::Text("issuerAuth"), ValueRef::Array(&[])),
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Map(&[])),
    ];
    let doc = document(
        "deviceMac",
        "doc",
        Some("issuerSigned"),
        Some(MapEntry::new(
            ValueRef::Text("issuerSigned"),
            ValueRef::Map(&issuer),
        )),
    )?;
    let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::IssuerNamespaces(
            IssuerNamespacesErrorReason::EmptyNamespaces
        ))
    );
    Ok(())
}

#[test]
fn nested_field_types_and_document_rfu_dispositions_are_explicit() -> Result<(), TestError> {
    let raw = encoded(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("docType"),
        ValueRef::Unsigned(0),
    )]))?;
    let input = response("1.0", 0, Some(&[raw.as_bytes()]), None)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::ExpectedText(ResponseField::DocType)
        ))
    );
    let doc = document(
        "deviceMac",
        "doc",
        None,
        Some(MapEntry::new(
            ValueRef::Text("future"),
            ValueRef::Bool(false),
        )),
    )?;
    let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ResponseWire(
            ResponseWireErrorReason::UnexpectedField(ResponseField::Document)
        ))
    );
    assert!(
        UnverifiedDeviceResponse::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft
        )
        .is_ok()
    );
    Ok(())
}
fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    UnverifiedDeviceResponse::parse::<1048576>(input, profile)
        .err()
        .map(ReaderError::reason)
}
