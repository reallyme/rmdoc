// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, FloatPolicy, LengthPolicy, Limits, MapEntry, MapOrdering, Profile,
    Serialization, ValueRef, encode, frame_exact,
};
use mdoc_core::ReaderError;
use mdoc_verifier::VerificationError;
use thiserror::Error;
pub const AUTH: &[u8] = b"\x84\x40\xa0\x44\xd8\x18\x41\xa0\x40";
#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic issuer codec failed")]
    Codec(#[from] CborError),
    #[error("reader wire failed")]
    Reader(#[from] ReaderError),
    #[error("shared input preparation failed")]
    Verification(#[from] VerificationError),
    #[error("synthetic view missing")]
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
#[allow(
    dead_code,
    reason = "shared synthetic helpers serve separate integration binaries"
)]
pub fn item(id: u64, name: &str) -> Result<EncodedCbor, TestError> {
    let payload = encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(id)),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
        MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(name)),
        MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Bool(true)),
    ]))?;
    let payload = ValueRef::Bytes(payload.as_bytes());
    encoded(&ValueRef::Tag(24, &payload))
}
#[allow(
    dead_code,
    reason = "shared synthetic helpers serve separate integration binaries"
)]
pub fn issuer(namespaces: Option<&[u8]>, auth: &[u8]) -> Result<EncodedCbor, TestError> {
    let auth = frame_exact(auth, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let namespaces = namespaces
        .map(|b| frame_exact(b, Limits::default(), LengthPolicy::DefiniteOnly))
        .transpose()?;
    let mut fields = vec![MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Received(&auth),
    )];
    if let Some(ns) = namespaces.as_ref() {
        fields.push(MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Received(ns),
        ));
    }
    encoded(&ValueRef::Map(&fields))
}
pub fn response(doc_type: &str, issuer: &[u8]) -> Result<EncodedCbor, TestError> {
    let issuer = frame_exact(issuer, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let auth = frame_exact(AUTH, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let ns = ValueRef::Bytes(b"\xa0");
    let authentication = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Received(&auth),
    )];
    let device = [
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Tag(24, &ns)),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&authentication)),
    ];
    let doc = [
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(doc_type)),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Received(&issuer)),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&device)),
    ];
    encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(
            ValueRef::Text("documents"),
            ValueRef::Array(&[ValueRef::Map(&doc)]),
        ),
    ]))
}
