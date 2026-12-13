// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{CborError, EncodedCbor, Limits, Profile, ValueRef, encode};
use mdoc_core::ReaderError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic response-error codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic response-error model operation failed")]
    Reader(#[from] ReaderError),
}
pub(super) fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(value, Profile::preferred(), Limits::default())?)
}
