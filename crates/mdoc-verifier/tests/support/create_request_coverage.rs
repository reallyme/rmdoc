// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, FloatPolicy, LengthPolicy, Limits, MapEntry, MapOrdering, Profile,
    Serialization, ValueRef, encode, frame_exact,
};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentType, ElementIdentifier, Namespace, ReaderError,
    RequestPlanProfile, RequestedElement, RequestedNamespace, RetentionIntent,
};
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic disclosure codec failed")]
    Codec(#[from] CborError),
    #[error("synthetic disclosure model failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic request coverage failed")]
    Verification(#[from] mdoc_verifier::VerificationError),
    #[error("synthetic disclosure view unavailable")]
    Missing,
}
pub fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    let profile = Profile::new(
        Serialization::Received,
        LengthPolicy::DefiniteOnly,
        FloatPolicy::All,
        MapOrdering::Received,
    )?;
    Ok(encode(value, profile, Limits::default())?)
}
pub fn document(
    kind: &str,
    issuer: &[(&str, &str, &[u8])],
    device: &[(&str, &str, &[u8])],
    errors: Option<(&str, &str)>,
) -> Result<EncodedCbor, TestError> {
    let mut items = Vec::new();
    for (index, (_, id, value)) in issuer.iter().enumerate() {
        let value = frame_exact(value, Limits::default(), LengthPolicy::DefiniteOnly)?;
        let item = encoded(&ValueRef::Map(&[
            MapEntry::new(
                ValueRef::Text("digestID"),
                ValueRef::Unsigned(u64::try_from(index).map_err(|_| TestError::Missing)?),
            ),
            MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
            MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(id)),
            MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Received(&value)),
        ]))?;
        items.push(encoded(&ValueRef::Tag(
            24,
            &ValueRef::Bytes(item.as_bytes()),
        ))?);
    }
    let item_frames = items
        .iter()
        .map(|v| frame_exact(v.as_bytes(), Limits::default(), LengthPolicy::DefiniteOnly))
        .collect::<Result<Vec<_>, _>>()?;
    let issuer_names = issuer.iter().map(|v| v.0).collect::<BTreeSet<_>>();
    let issuer_values = issuer_names
        .iter()
        .map(|name| {
            issuer
                .iter()
                .zip(&item_frames)
                .filter(|(v, _)| v.0 == *name)
                .map(|(_, frame)| ValueRef::Received(frame))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let issuer_map = issuer_names
        .iter()
        .zip(&issuer_values)
        .map(|(name, values)| MapEntry::new(ValueRef::Text(name), ValueRef::Array(values)))
        .collect::<Vec<_>>();
    let issuer_auth = [
        ValueRef::Bytes(&[]),
        ValueRef::Map(&[]),
        ValueRef::Bytes(&[]),
        ValueRef::Bytes(&[]),
    ];
    let mut issuer_fields = vec![MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Array(&issuer_auth),
    )];
    if !issuer.is_empty() {
        issuer_fields.push(MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Map(&issuer_map),
        ));
    }
    let device_frames = device
        .iter()
        .map(|v| frame_exact(v.2, Limits::default(), LengthPolicy::DefiniteOnly))
        .collect::<Result<Vec<_>, _>>()?;
    let device_names = device.iter().map(|v| v.0).collect::<BTreeSet<_>>();
    let device_values = device_names
        .iter()
        .map(|name| {
            device
                .iter()
                .zip(&device_frames)
                .filter(|(v, _)| v.0 == *name)
                .map(|(v, frame)| MapEntry::new(ValueRef::Text(v.1), ValueRef::Received(frame)))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let device_map = device_names
        .iter()
        .zip(&device_values)
        .map(|(name, values)| MapEntry::new(ValueRef::Text(name), ValueRef::Map(values)))
        .collect::<Vec<_>>();
    let namespaces = encoded(&ValueRef::Map(&device_map))?;
    let auth = [
        ValueRef::Bytes(&[]),
        ValueRef::Map(&[]),
        ValueRef::Null,
        ValueRef::Bytes(&[]),
    ];
    let device_auth = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Array(&auth),
    )];
    let namespace_bytes = ValueRef::Bytes(namespaces.as_bytes());
    let device_fields = [
        MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Tag(24, &namespace_bytes),
        ),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&device_auth)),
    ];
    let error_element = [MapEntry::new(
        ValueRef::Text(errors.map_or("unused", |v| v.1)),
        ValueRef::Unsigned(0),
    )];
    let error_map = [MapEntry::new(
        ValueRef::Text(errors.map_or("unused", |v| v.0)),
        ValueRef::Map(&error_element),
    )];
    let mut fields = vec![
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(kind)),
        MapEntry::new(
            ValueRef::Text("issuerSigned"),
            ValueRef::Map(&issuer_fields),
        ),
        MapEntry::new(
            ValueRef::Text("deviceSigned"),
            ValueRef::Map(&device_fields),
        ),
    ];
    if errors.is_some() {
        fields.push(MapEntry::new(
            ValueRef::Text("errors"),
            ValueRef::Map(&error_map),
        ));
    }
    encoded(&ValueRef::Map(&fields))
}
pub fn response(documents: &[EncodedCbor], version: &str) -> Result<EncodedCbor, TestError> {
    let frames = documents
        .iter()
        .map(|v| frame_exact(v.as_bytes(), Limits::default(), LengthPolicy::DefiniteOnly))
        .collect::<Result<Vec<_>, _>>()?;
    let values = frames.iter().map(ValueRef::Received).collect::<Vec<_>>();
    let mut fields = vec![
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text(version)),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
    ];
    if !documents.is_empty() {
        fields.push(MapEntry::new(
            ValueRef::Text("documents"),
            ValueRef::Array(&values),
        ));
    }
    encoded(&ValueRef::Map(&fields))
}
pub fn with_plan<T>(
    profile: RequestPlanProfile,
    count: usize,
    names: &[&str],
    test: impl FnOnce(&DeviceRequestPlan<'_>) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let doc = DocumentType::new("example.id")?;
    let ns = Namespace::new("n")?;
    let ids = names
        .iter()
        .map(|v| ElementIdentifier::new(v))
        .collect::<Result<Vec<_>, _>>()?;
    let elements = ids
        .iter()
        .enumerate()
        .map(|(i, v)| {
            RequestedElement::new(
                v,
                if i % 2 == 0 {
                    RetentionIntent::TransactionOnly
                } else {
                    RetentionIntent::IntendToRetain
                },
            )
        })
        .collect::<Vec<_>>();
    let groups = [RequestedNamespace::new(&ns, &elements)?];
    let docs = (0..count)
        .map(|_| DisclosureRequest::new(&doc, &groups))
        .collect::<Result<Vec<_>, _>>()?;
    test(&DeviceRequestPlan::new(profile, &docs, None)?)
}
