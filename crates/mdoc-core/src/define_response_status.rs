// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ReaderError, ResponseWireErrorReason};
const NORMAL: u64 = 0;
const GENERAL_ERROR: u64 = 10;
const CBOR_DECODING_ERROR: u64 = 11;
const CBOR_VALIDATION_ERROR: u64 = 12;

/// Processing metadata from 2021 table 8 / DIS table 3, never acceptance.
///
/// These four fixed public code points contain no identity/key material and may
/// be copied. Normal processing does not authenticate any returned document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseStatus {
    /// The peer reports normal processing, without a credential validity claim.
    NormalProcessing,
    /// The peer reports a general processing error.
    GeneralError,
    /// The peer reports request CBOR decoding failure.
    CborDecodingError,
    /// The peer reports request CBOR validation failure.
    CborValidationError,
}
impl ResponseStatus {
    pub(crate) fn from_code(code: u64) -> Result<Self, ReaderError> {
        match code {
            NORMAL => Ok(Self::NormalProcessing),
            GENERAL_ERROR => Ok(Self::GeneralError),
            CBOR_DECODING_ERROR => Ok(Self::CborDecodingError),
            CBOR_VALIDATION_ERROR => Ok(Self::CborValidationError),
            _ => Err(ResponseWireErrorReason::InvalidStatus.into()),
        }
    }
    /// Return the fixed processing code, distinct from data-handling error codes.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::NormalProcessing => NORMAL,
            Self::GeneralError => GENERAL_ERROR,
            Self::CborDecodingError => CBOR_DECODING_ERROR,
            Self::CborValidationError => CBOR_VALIDATION_ERROR,
        }
    }
}
