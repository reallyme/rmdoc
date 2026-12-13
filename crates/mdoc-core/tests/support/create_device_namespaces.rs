// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    DeviceNameSpacesBytes, DeviceNamespacesErrorReason, ErrorReason, IsoEncodingProfile,
    ReaderError,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic device namespace codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic device namespace reader operation failed")]
    Reader(#[from] ReaderError),
}

impl From<DeviceNamespacesErrorReason> for TestError {
    fn from(reason: DeviceNamespacesErrorReason) -> Self {
        Self::Reader(reason.into())
    }
}

pub(super) fn wrap(payload: &[u8]) -> Result<EncodedCbor, TestError> {
    let bytes = ValueRef::Bytes(payload);
    Ok(encode(
        &ValueRef::Tag(24, &bytes),
        Profile::preferred(),
        Limits::default(),
    )?)
}

pub(super) fn collection(groups: &[(&str, &[MapEntry<'_>])]) -> Result<EncodedCbor, TestError> {
    let fields: Vec<_> = groups
        .iter()
        .map(|(name, elements)| MapEntry::new(ValueRef::Text(name), ValueRef::Map(elements)))
        .collect();
    let payload = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    wrap(payload.as_bytes())
}

pub(super) fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    DeviceNameSpacesBytes::parse::<262_144>(input, profile)
        .err()
        .map(ReaderError::reason)
}
