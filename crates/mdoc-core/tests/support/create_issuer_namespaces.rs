// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode, frame_exact,
};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, IssuerNameSpaces, IssuerNamespacesErrorReason, ReaderError,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic namespace codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic namespace reader operation failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic namespace arithmetic failed")]
    Arithmetic,
}

impl From<IssuerNamespacesErrorReason> for TestError {
    fn from(reason: IssuerNamespacesErrorReason) -> Self {
        Self::Reader(reason.into())
    }
}

pub(super) fn item(id: u64, name: &str, value: ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    let fields = [
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(id)),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
        MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(name)),
        MapEntry::new(ValueRef::Text("elementValue"), value),
    ];
    let payload = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    let bytes = ValueRef::Bytes(payload.as_bytes());
    Ok(encode(
        &ValueRef::Tag(24, &bytes),
        Profile::preferred(),
        Limits::default(),
    )?)
}

pub(super) fn collection(groups: &[(&str, &[EncodedCbor])]) -> Result<EncodedCbor, TestError> {
    let frames = groups
        .iter()
        .map(|(_, items)| {
            items
                .iter()
                .map(|item| {
                    frame_exact(
                        item.as_bytes(),
                        Limits::default(),
                        LengthPolicy::DefiniteOnly,
                    )
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let arrays: Vec<Vec<ValueRef<'_>>> = frames
        .iter()
        .map(|items| items.iter().map(ValueRef::Received).collect())
        .collect();
    let fields: Vec<MapEntry<'_>> = groups
        .iter()
        .zip(&arrays)
        .map(|((name, _), items)| MapEntry::new(ValueRef::Text(name), ValueRef::Array(items)))
        .collect();
    Ok(encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?)
}

pub(super) fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    IssuerNameSpaces::parse::<262_144>(input, profile)
        .err()
        .map(ReaderError::reason)
}
