// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, FloatPolicy, LengthPolicy, Limits, MapEntry, MapOrdering, Profile,
    Serialization, ValueRef, encode, frame_exact,
};
use mdoc_core::ReaderError;
use mdoc_verifier::VerificationError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic integrity codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic integrity model operation failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic integrity operation failed")]
    Verifier(#[from] VerificationError),
}
type DigestFixture<'a> = (u64, &'a [u8]);
type CatalogNamespace<'a> = (&'a str, &'a [DigestFixture<'a>]);
type IssuerNamespace<'a> = (&'a str, &'a [&'a [u8]]);

pub(super) fn item(id: u64, value: bool) -> Result<EncodedCbor, TestError> {
    let fields = [
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(id)),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
        MapEntry::new(
            ValueRef::Text("elementIdentifier"),
            ValueRef::Text("age_over_21"),
        ),
        MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Bool(value)),
    ];
    let body = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    let bytes = ValueRef::Bytes(body.as_bytes());
    Ok(encode(
        &ValueRef::Tag(24, &bytes),
        Profile::preferred(),
        Limits::default(),
    )?)
}
pub(super) fn issuer(groups: &[IssuerNamespace<'_>]) -> Result<EncodedCbor, TestError> {
    let frames: Vec<Vec<_>> = groups
        .iter()
        .map(|(_, items)| {
            items
                .iter()
                .map(|b| frame_exact(b, Limits::default(), LengthPolicy::DefiniteOnly))
                .collect::<Result<_, _>>()
        })
        .collect::<Result<_, _>>()?;
    let arrays: Vec<Vec<_>> = frames
        .iter()
        .map(|items| items.iter().map(ValueRef::Received).collect())
        .collect();
    let fields: Vec<_> = groups
        .iter()
        .zip(&arrays)
        .map(|((name, _), items)| MapEntry::new(ValueRef::Text(name), ValueRef::Array(items)))
        .collect();
    let profile = Profile::new(
        Serialization::Received,
        LengthPolicy::DefiniteOnly,
        FloatPolicy::All,
        MapOrdering::Received,
    )?;
    Ok(encode(&ValueRef::Map(&fields), profile, Limits::default())?)
}
pub(super) fn catalog(groups: &[CatalogNamespace<'_>]) -> Result<EncodedCbor, TestError> {
    let maps: Vec<Vec<_>> = groups
        .iter()
        .map(|(_, items)| {
            items
                .iter()
                .map(|(id, bytes)| MapEntry::new(ValueRef::Unsigned(*id), ValueRef::Bytes(bytes)))
                .collect()
        })
        .collect();
    let fields: Vec<_> = groups
        .iter()
        .zip(&maps)
        .map(|((name, _), items)| MapEntry::new(ValueRef::Text(name), ValueRef::Map(items)))
        .collect();
    Ok(encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?)
}
