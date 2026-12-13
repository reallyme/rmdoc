// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{ErrorReason, ReaderError, RetrievalErrorReason};
use thiserror::Error;

#[allow(
    dead_code,
    reason = "shared fixture helpers serve separate integration-test binaries"
)]
pub const UUID: &[u8; 16] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x80\x09\x0a\x0b\x0c\x0d\x0e\x0f";
#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic retrieval encoding failed")]
    Codec(#[from] CborError),
    #[error("retrieval operation failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic retrieval view missing")]
    Missing,
}
pub fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(value, Profile::preferred(), Limits::default())?)
}
pub fn entry(label: u64, value: ValueRef<'_>) -> MapEntry<'_> {
    MapEntry::new(ValueRef::Unsigned(label), value)
}
pub fn one(kind: u64, version: u64, options: ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    let method = [
        ValueRef::Unsigned(kind),
        ValueRef::Unsigned(version),
        options,
    ];
    encoded(&ValueRef::Array(&[ValueRef::Array(&method)]))
}
#[allow(
    dead_code,
    reason = "shared fixture helpers serve separate integration-test binaries"
)]
pub fn nfc(command: u64, response: u64) -> Result<EncodedCbor, TestError> {
    one(
        1,
        1,
        ValueRef::Map(&[
            entry(0, ValueRef::Unsigned(command)),
            entry(1, ValueRef::Unsigned(response)),
        ]),
    )
}
#[allow(
    dead_code,
    reason = "shared fixture helpers serve separate integration-test binaries"
)]
pub fn ble(
    peripheral: bool,
    central: bool,
    extra: Option<MapEntry<'_>>,
) -> Result<EncodedCbor, TestError> {
    let mut entries = vec![
        entry(0, ValueRef::Bool(peripheral)),
        entry(1, ValueRef::Bool(central)),
    ];
    if peripheral {
        entries.push(entry(10, ValueRef::Bytes(UUID)));
    }
    if central {
        entries.push(entry(11, ValueRef::Bytes(UUID)));
    }
    if let Some(extra) = extra {
        entries.push(extra);
    }
    one(2, 1, ValueRef::Map(&entries))
}
pub fn reason(reason: RetrievalErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::Retrieval(reason))
}
