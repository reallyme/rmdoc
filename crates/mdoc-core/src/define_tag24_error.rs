// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed tag-24 reader policy failures without received bytes or dependency text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum Tag24ErrorReason {
    /// This reader boundary requires the encoded-CBOR tag.
    #[error("expected reader CBOR tag 24")]
    UnexpectedTag,
    /// Tag 24 must wrap a byte string at this boundary.
    #[error("expected reader CBOR byte string")]
    ExpectedByteString,
    /// A header or declared payload extends beyond the received input.
    #[error("truncated reader CBOR wrapper")]
    Truncated,
    /// Definite framing is required by the selected reader boundary.
    #[error("indefinite reader CBOR wrapper")]
    IndefiniteLength,
    /// An initial byte uses a reserved additional-information value.
    #[error("reserved reader CBOR argument")]
    ReservedArgument,
    /// A header uses an otherwise malformed CBOR argument representation.
    #[error("invalid reader CBOR wrapper header")]
    InvalidHeader,
    /// Additional bytes follow the complete wrapper.
    #[error("trailing reader CBOR data")]
    TrailingData,
    /// A selected profile requires shortest tag and length arguments.
    #[error("non-preferred reader CBOR wrapper header")]
    NonPreferredHeader,
    /// The provider rejected this narrow operation outside its expected domain.
    #[error("reader CBOR provider contract failed")]
    ProviderContract,
}
