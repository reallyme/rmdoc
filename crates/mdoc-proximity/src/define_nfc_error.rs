// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;
/// Fixed NFC carrier/limit reasons without raw NDEF or peer identifiers.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum NfcErrorReason {
    /// Trusted native record metadata does not match the ISO NFC carrier relationship.
    #[error("NFC carrier record binding failed")]
    RecordBinding,
    /// Carrier payload exceeds the local fixed work bound.
    #[error("NFC carrier exceeds limit")]
    PayloadLimit,
    /// Only carrier version 1 is implemented.
    #[error("unsupported NFC carrier version")]
    Version,
    /// A complete field or unsigned value is absent.
    #[error("truncated NFC carrier")]
    Truncated,
    /// Field length or unsigned integer width violates the selected carrier profile.
    #[error("invalid NFC carrier field length")]
    FieldLength,
    /// Version 1 does not define this field type.
    #[error("unknown NFC carrier field")]
    UnknownField,
    /// A known carrier field appears twice.
    #[error("duplicate NFC carrier field")]
    DuplicateField,
    /// The version 1 table places command capacity before response capacity.
    #[error("invalid NFC carrier field order")]
    FieldOrder,
    /// A mandatory peer capacity is absent.
    #[error("missing NFC carrier capacity")]
    MissingField,
    /// A peer command/response capacity is outside the ISO range.
    #[error("invalid NFC peer data capacity")]
    PeerCapacity,
    /// Native data-field capacity is zero or exceeds the ISO representation.
    #[error("invalid native NFC data capacity")]
    NativeCapacity,
}
/// Allocation-free NFC domain error suitable for deterministic native mapping.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct NfcError {
    reason: NfcErrorReason,
}
impl NfcError {
    /// Return a fixed reason without formatting peer data.
    #[must_use]
    pub const fn reason(self) -> NfcErrorReason {
        self.reason
    }
}
impl From<NfcErrorReason> for NfcError {
    fn from(reason: NfcErrorReason) -> Self {
        Self { reason }
    }
}
