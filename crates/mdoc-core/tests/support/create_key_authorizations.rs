// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, KeyAuthorizationErrorReason, KeyAuthorizations, ReaderError,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic authorization codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic authorization reader operation failed")]
    Reader(#[from] ReaderError),
}

impl From<KeyAuthorizationErrorReason> for TestError {
    fn from(reason: KeyAuthorizationErrorReason) -> Self {
        Self::Reader(reason.into())
    }
}

pub(super) fn policy(fields: &[MapEntry<'_>]) -> Result<EncodedCbor, TestError> {
    Ok(encode(
        &ValueRef::Map(fields),
        Profile::preferred(),
        Limits::default(),
    )?)
}

pub(super) fn device(groups: &[(&str, &[&str])]) -> Result<EncodedCbor, TestError> {
    let elements: Vec<Vec<_>> = groups
        .iter()
        .map(|(_, ids)| {
            ids.iter()
                .map(|id| MapEntry::new(ValueRef::Text(id), ValueRef::Null))
                .collect()
        })
        .collect();
    let fields: Vec<_> = groups
        .iter()
        .zip(&elements)
        .map(|((name, _), elements)| MapEntry::new(ValueRef::Text(name), ValueRef::Map(elements)))
        .collect();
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

pub(super) fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    KeyAuthorizations::parse::<262_144>(input, profile)
        .err()
        .map(ReaderError::reason)
}
