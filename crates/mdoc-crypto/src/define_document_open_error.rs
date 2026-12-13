// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::ReaderError;
use thiserror::Error;

/// Bounded document-response key generation and open failures.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DocumentOpenErrorReason {
    /// The selected provider could not generate a fresh recipient key.
    #[error("document-response key generation failed")]
    KeyGeneration,
    /// The entropy source failed before a key could be issued.
    #[error("document-response entropy unavailable")]
    Entropy,
    /// The received COSE recipient or session key is unusable.
    #[error("invalid document-response key")]
    InvalidKey,
    /// The selected owner does not match the key advertised in the request.
    #[error("document-response key does not match the request")]
    RecipientMismatch,
    /// The request selected the same key for session and document encryption.
    #[error("document-response key reused the session key")]
    SessionKeyReuse,
    /// The raw transcript or ciphertext exceeds the shared HPKE bound.
    #[error("document-response HPKE input exceeds its bound")]
    InputLimit,
    /// The encapsulated point or ciphertext representation is invalid.
    #[error("malformed document-response HPKE input")]
    MalformedCiphertext,
    /// Authentication failed for the ciphertext and its exact recipient context.
    #[error("document-response ciphertext did not authenticate")]
    AuthenticationFailed,
    /// The shared cryptographic provider failed without diagnostic data.
    #[error("document-response HPKE provider failed")]
    Provider,
    /// Opened bytes failed The edition-2 draft plaintext or requested-document shape.
    #[error("opened document-response wire failed: {0}")]
    Wire(ReaderError),
}

/// Typed HPKE document-response error without secret or raw dependency evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct DocumentOpenError {
    reason: DocumentOpenErrorReason,
}

impl DocumentOpenError {
    /// Return the stable failure reason.
    #[must_use]
    pub const fn reason(self) -> DocumentOpenErrorReason {
        self.reason
    }
}

impl From<DocumentOpenErrorReason> for DocumentOpenError {
    fn from(reason: DocumentOpenErrorReason) -> Self {
        Self { reason }
    }
}

impl From<ReaderError> for DocumentOpenError {
    fn from(error: ReaderError) -> Self {
        DocumentOpenErrorReason::Wire(error).into()
    }
}
