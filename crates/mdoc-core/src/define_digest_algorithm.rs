// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ReaderError, ValueDigestsErrorReason};

const SHA256_BYTES: usize = 32;
const SHA384_BYTES: usize = 48;
const SHA512_BYTES: usize = 64;

/// Exact ISO MSO digest wire selector, without a cryptographic implementation.
///
/// This public algorithm metadata contains no identity data and may be copied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MsoDigestAlgorithm {
    /// SHA-256, exactly the identifier `SHA-256` and a 32-byte output.
    Sha256,
    /// SHA-384, exactly the identifier `SHA-384` and a 48-byte output.
    Sha384,
    /// SHA-512, exactly the identifier `SHA-512` and a 64-byte output.
    Sha512,
}

impl MsoDigestAlgorithm {
    /// Select only the exact identifiers in 2021 table 21 / DIS table 16.
    ///
    /// # Errors
    /// Returns a fixed unsupported-algorithm reason without echoing input text.
    pub fn from_identifier(identifier: &str) -> Result<Self, ReaderError> {
        match identifier {
            "SHA-256" => Ok(Self::Sha256),
            "SHA-384" => Ok(Self::Sha384),
            "SHA-512" => Ok(Self::Sha512),
            _ => Err(ValueDigestsErrorReason::UnsupportedAlgorithm.into()),
        }
    }
    /// Return the exact standardized wire identifier.
    #[must_use]
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }
    /// Return the fingerprint length required by the selected algorithm.
    #[must_use]
    pub const fn output_bytes(self) -> usize {
        match self {
            Self::Sha256 => SHA256_BYTES,
            Self::Sha384 => SHA384_BYTES,
            Self::Sha512 => SHA512_BYTES,
        }
    }
}
