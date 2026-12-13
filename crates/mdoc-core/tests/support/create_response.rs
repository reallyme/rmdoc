// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, FloatPolicy, LengthPolicy, Limits, MapEntry, MapOrdering, Profile,
    Serialization, ValueRef, encode, frame_exact,
};
use mdoc_core::ReaderError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic response codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic response model operation failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic response view missing")]
    MissingView,
}
pub(super) fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(value, Profile::preferred(), Limits::default())?)
}
pub(super) fn document(
    kind: &str,
    doc_type: &str,
    omit: Option<&str>,
    extra: Option<MapEntry<'_>>,
) -> Result<EncodedCbor, TestError> {
    // Structurally shaped COSE arrays, without valid algorithms/signatures/MSO.
    // These fixtures test ISO containers and never claim authenticated credentials.
    let issuer_auth = [
        ValueRef::Bytes(&[]),
        ValueRef::Map(&[]),
        ValueRef::Bytes(b"\xd8\x18\x41\xa0"),
        ValueRef::Bytes(&[]),
    ];
    let device_auth = [
        ValueRef::Bytes(&[]),
        ValueRef::Map(&[]),
        ValueRef::Null,
        ValueRef::Bytes(&[]),
    ];
    let issuer = [MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Array(&issuer_auth),
    )];
    let auth = [MapEntry::new(
        ValueRef::Text(kind),
        ValueRef::Array(&device_auth),
    )];
    let namespace_bytes = ValueRef::Bytes(b"\xa0");
    let device = [
        MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Tag(24, &namespace_bytes),
        ),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&auth)),
    ];
    let mut fields = Vec::new();
    for (name, value) in [
        ("docType", ValueRef::Text(doc_type)),
        ("issuerSigned", ValueRef::Map(&issuer)),
        ("deviceSigned", ValueRef::Map(&device)),
    ] {
        if Some(name) != omit {
            fields.push(MapEntry::new(ValueRef::Text(name), value));
        }
    }
    if let Some(extra) = extra {
        fields.push(extra);
    }
    encoded(&ValueRef::Map(&fields))
}
pub(super) fn response(
    version: &str,
    status: u64,
    documents: Option<&[&[u8]]>,
    extra: Option<MapEntry<'_>>,
) -> Result<EncodedCbor, TestError> {
    let frames = documents
        .map(|docs| {
            docs.iter()
                .map(|b| frame_exact(b, Limits::default(), LengthPolicy::DefiniteOnly))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let values = frames
        .as_ref()
        .map(|items| items.iter().map(ValueRef::Received).collect::<Vec<_>>());
    let mut fields = vec![
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text(version)),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(status)),
    ];
    if let Some(values) = values.as_ref() {
        fields.push(MapEntry::new(
            ValueRef::Text("documents"),
            ValueRef::Array(values),
        ));
    }
    if let Some(extra) = extra {
        fields.push(extra);
    }
    let profile = Profile::new(
        Serialization::Received,
        LengthPolicy::DefiniteOnly,
        FloatPolicy::All,
        MapOrdering::Received,
    )?;
    Ok(encode(&ValueRef::Map(&fields), profile, Limits::default())?)
}
