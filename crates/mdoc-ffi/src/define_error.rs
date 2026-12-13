// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// The ABI enums take their discriminants from the Protobuf contract. A
// fieldless `#[repr]` enum converts losslessly to its discriminant, and
// `TryFrom` is unavailable in discriminant expressions and `const fn`.
#![allow(
    clippy::as_conversions,
    reason = "lossless discriminant conversions for ABI enums"
)]

use rmdoc_proto_codec::v1::NativeErrorReason as Reason;
use std::panic::{AssertUnwindSafe, catch_unwind};
use thiserror::Error;

/// Typed ABI failures whose discriminants come from the Protobuf contract.
/// Successful requests carry the generated Protobuf operation outcome.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
#[repr(i32)]
pub enum NativeReaderError {
    /// A buffer reference is null with a nonzero count or has an invalid address range.
    #[error("invalid native buffer")]
    InvalidBuffer = Reason::InvalidBuffer as i32,
    /// A buffer is larger than the native operation accepts.
    #[error("native buffer size exceeds the limit")]
    SizeLimit = Reason::SizeLimit as i32,
    /// A handle was invalid, absent, or released.
    #[error("invalid native handle")]
    InvalidHandle = Reason::InvalidHandle as i32,
    /// A destination was too small to receive the entire response.
    #[error("native destination is too small")]
    BufferTooSmall = Reason::BufferTooSmall as i32,
    /// The process could not reserve storage or another response handle.
    #[error("native response storage unavailable")]
    ResourceExhausted = Reason::ResourceExhausted as i32,
    /// The existing SDK codec could not produce a response.
    #[error("native response encoding failed")]
    ResponseEncoding = Reason::ResponseEncoding as i32,
    /// An internal failure interrupted the ABI operation.
    #[error("native reader internal failure")]
    InternalFailure = Reason::InternalFailure as i32,
    /// The managed runtime could not complete its memory transfer.
    #[error("managed runtime transfer failed")]
    PlatformFailure = Reason::PlatformFailure as i32,
}

impl NativeReaderError {
    /// Return the stable negative numeric value used by the native adapter.
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }
}

// These operations borrow inputs and expose only checked copies or numeric
// handles. The ABI must contain unexpected unwinds without formatting payloads.
pub(crate) fn ffi_result(operation: impl FnOnce() -> Result<i64, NativeReaderError>) -> i64 {
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => i64::from(error.code()),
        Err(payload) => {
            // An opaque panic payload may itself unwind when destroyed.
            // Contain it before returning across the foreign boundary.
            core::mem::forget(payload);
            i64::from(NativeReaderError::InternalFailure.code())
        }
    }
}
