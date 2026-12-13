// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::Mac0ErrorReason;
use thiserror::Error;

/// Stable cryptographic boundary reasons containing no key or evidence material.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CryptoErrorReason {
    /// A detached COSE signature operation failed without received data.
    #[error("reader detached signature failed: {0}")]
    Sign1(crate::Sign1ErrorReason),
    /// A secret has an invalid fixed length or exceeds the local secret limit.
    #[error("invalid reader secret length")]
    InvalidSecretLength,
    /// The selected GCM nonce must contain exactly 96 bits.
    #[error("invalid reader GCM nonce length")]
    InvalidNonceLength,
    /// The HKDF output length is zero or exceeds the SHA-256 expansion bound.
    #[error("invalid reader key derivation output length")]
    InvalidOutputLength,
    /// A local input or context byte limit would be exceeded.
    #[error("reader crypto input exceeds its byte limit")]
    InputTooLarge,
    /// A length cannot be represented without overflow.
    #[error("reader crypto byte length overflow")]
    LengthOverflow,
    /// Protected storage could not be reserved.
    #[error("reader crypto allocation failed")]
    AllocationFailed,
    /// A complete authentication tag is absent.
    #[error("invalid reader ciphertext length")]
    InvalidCiphertextLength,
    /// The selected key derivation operation failed.
    #[error("reader key derivation failed")]
    KeyDerivationFailed,
    /// The selected encryption operation failed.
    #[error("reader encryption failed")]
    EncryptionFailed,
    /// Ciphertext, tag, nonce, key, or additional data did not authenticate.
    #[error("reader ciphertext authentication failed")]
    AuthenticationFailed,
    /// The provider returned an output inconsistent with its operation contract.
    #[error("invalid reader crypto provider output")]
    InvalidProviderOutput,
    /// A secure entropy source failed, possibly after writing partial output.
    #[error("reader entropy unavailable")]
    EntropyUnavailable,
    /// All candidates exceeded the local key-generation work limit.
    #[error("reader key generation attempts exhausted")]
    KeyGenerationExhausted,
    /// The primitive failed to construct an ephemeral key pair.
    #[error("reader key generation failed")]
    KeyGenerationFailed,
    /// A SEC1 input has an unsupported prefix or length.
    #[error("invalid reader public key encoding")]
    InvalidPublicKeyEncoding,
    /// A peer point is not a valid non-identity point on the selected curve.
    #[error("invalid reader public key")]
    InvalidPublicKey,
    /// The selected key-agreement primitive failed.
    #[error("reader key agreement failed")]
    KeyAgreementFailed,
    /// A detached COSE Mac0 operation failed for a fixed domain reason.
    #[error("reader detached Mac0 failed: {0}")]
    Mac0(Mac0ErrorReason),
    /// A received digest does not have the selected algorithm's exact length.
    #[error("invalid reader digest length")]
    InvalidDigestLength,
    /// The expected digest belongs to a different algorithm.
    #[error("reader digest algorithm mismatch")]
    DigestAlgorithmMismatch,
    /// The computed digest did not match the supplied expected bytes.
    #[error("reader digest mismatch")]
    DigestMismatch,
    /// An injected digest operation failed without caller-safe detail.
    #[error("reader digest provider failed")]
    DigestFailed,
}

/// Deterministic allocation-free error without dependency text or raw evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct CryptoError {
    reason: CryptoErrorReason,
}

impl CryptoError {
    /// Construct an error from a fixed domain reason.
    #[must_use]
    pub const fn new(reason: CryptoErrorReason) -> Self {
        Self { reason }
    }

    /// Return the reason without formatting diagnostic text.
    #[must_use]
    pub const fn reason(self) -> CryptoErrorReason {
        self.reason
    }
}

impl From<CryptoErrorReason> for CryptoError {
    fn from(reason: CryptoErrorReason) -> Self {
        Self::new(reason)
    }
}
