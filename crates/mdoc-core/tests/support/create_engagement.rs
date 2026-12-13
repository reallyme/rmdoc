// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode, frame_exact,
};
use mdoc_core::{EngagementErrorReason, ErrorReason, ReaderError};
use thiserror::Error;

pub const KEY: &[u8] = b"\xa1\x01\x02";
#[allow(
    dead_code,
    reason = "shared fixture helpers serve separate integration test binaries"
)]
pub const METHODS: &[u8] = include_bytes!("../../../../fuzz/seeds/retrieval_methods/nfc-short");
#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic engagement encoding failed")]
    Codec(#[from] CborError),
    #[error("engagement operation failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic engagement view missing")]
    Missing,
}
pub fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(value, Profile::preferred(), Limits::default())?)
}
pub fn entry(label: u64, value: ValueRef<'_>) -> MapEntry<'_> {
    MapEntry::new(ValueRef::Unsigned(label), value)
}
#[allow(
    dead_code,
    reason = "shared fixture helpers serve separate integration test binaries"
)]
pub fn security(suite: ValueRef<'_>, key: &[u8]) -> Result<EncodedCbor, TestError> {
    let key = ValueRef::Bytes(key);
    encoded(&ValueRef::Array(&[suite, ValueRef::Tag(24, &key)]))
}
pub fn device(
    version: &str,
    methods: Option<&[u8]>,
    extra: Vec<MapEntry<'_>>,
    raw_security: Option<&[u8]>,
) -> Result<EncodedCbor, TestError> {
    // These fixtures have a COSE key-type field only, without usable coordinates.
    // They test unverified wire/ownership boundaries, never a live cryptographic key.
    let default = security(ValueRef::Unsigned(1), KEY)?;
    let security = frame_exact(
        raw_security.unwrap_or(default.as_bytes()),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let methods = methods
        .map(|b| frame_exact(b, Limits::default(), LengthPolicy::DefiniteOnly))
        .transpose()?;
    let mut fields = vec![
        entry(0, ValueRef::Text(version)),
        entry(1, ValueRef::Received(&security)),
    ];
    if let Some(methods) = methods.as_ref() {
        fields.push(entry(2, ValueRef::Received(methods)));
    }
    for additional in extra {
        fields.push(additional);
    }
    encoded(&ValueRef::Map(&fields))
}
pub fn reason(reason: EngagementErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::Engagement(reason))
}
