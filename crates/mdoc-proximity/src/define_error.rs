// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ReaderCipherDirection;
use mdoc_crypto::CryptoError;
use thiserror::Error;
/// Fixed reader cipher boundary failures; never includes key, payload or nonce data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ProximityErrorReason {
    /// Exact engagement metadata did not advertise cipher suite 1.
    #[error("unsupported proximity cipher suite")]
    UnsupportedCipherSuite,
    /// Raw agreement material has no supported suite 1 output representation length.
    #[error("invalid proximity agreement output length")]
    InvalidAgreementLength,
    /// A shared provider rejected the configured primitive operation.
    #[error("proximity cryptographic operation failed: {0}")]
    Crypto(CryptoError),
    /// Provider output contradicted its selected algorithm or exact size contract.
    #[error("proximity crypto provider contract failed")]
    InvalidProviderOutput,
    /// No operation is permitted after local termination or a failed operation.
    #[error("proximity cipher is closed")]
    Closed,
    /// This direction has already used its final permissible counter.
    #[error("proximity cipher counter exhausted: {0:?}")]
    CounterExhausted(ReaderCipherDirection),
    /// A request or ciphertext exceeded its local primitive work cap.
    #[error("proximity cipher message exceeds limit")]
    MessageTooLarge,
    /// A response has no complete 128-bit authentication tag.
    #[error("proximity ciphertext is truncated")]
    TruncatedCiphertext,
}
/// Allocation-free typed proximity error suitable for deterministic adapter mapping.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct ProximityError {
    reason: ProximityErrorReason,
}
impl ProximityError {
    /// Return a fixed reason without exposing raw evidence.
    #[must_use]
    pub const fn reason(self) -> ProximityErrorReason {
        self.reason
    }
}
impl From<ProximityErrorReason> for ProximityError {
    fn from(reason: ProximityErrorReason) -> Self {
        Self { reason }
    }
}
impl From<CryptoError> for ProximityError {
    fn from(error: CryptoError) -> Self {
        ProximityErrorReason::Crypto(error).into()
    }
}
