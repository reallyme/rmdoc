// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::ReaderError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic key-info codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic key-info model operation failed")]
    Reader(#[from] ReaderError),
}
pub(super) fn map(fields: &[MapEntry<'_>]) -> Result<EncodedCbor, TestError> {
    Ok(encode(
        &ValueRef::Map(fields),
        Profile::preferred(),
        Limits::default(),
    )?)
}
