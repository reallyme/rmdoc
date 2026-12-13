// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, FloatPolicy, LengthPolicy, Limits, MapEntry, MapOrdering, Profile,
    Serialization, ValueRef, encode, frame_exact,
};
use mdoc_core::ReaderError;
use thiserror::Error;
#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic authentication input codec failed")]
    Codec(#[from] CborError),
    #[error("authentication input model failed")]
    Reader(#[from] ReaderError),
    #[allow(
        dead_code,
        reason = "shared synthetic helpers serve separate test and seed-producer binaries"
    )]
    #[error("synthetic authentication input view missing")]
    Missing,
}
pub fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(
        value,
        Profile::new(
            Serialization::Received,
            LengthPolicy::DefiniteOnly,
            FloatPolicy::All,
            MapOrdering::Received,
        )?,
        Limits::default(),
    )?)
}
pub fn response(
    doc_type: &str,
    namespaces: &[u8],
    mechanism: &str,
) -> Result<EncodedCbor, TestError> {
    let namespaces = frame_exact(namespaces, Limits::default(), LengthPolicy::DefiniteOnly)?;
    // Shaped COSE only: these fixtures establish no signature, MAC or issuer trust.
    let sign1 = [
        ValueRef::Bytes(&[]),
        ValueRef::Map(&[]),
        ValueRef::Null,
        ValueRef::Bytes(&[]),
    ];
    let issuer = [MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Array(&sign1),
    )];
    let auth = [MapEntry::new(
        ValueRef::Text(mechanism),
        ValueRef::Array(&sign1),
    )];
    let device = [
        MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Received(&namespaces),
        ),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&auth)),
    ];
    let doc = [
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(doc_type)),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Map(&issuer)),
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
