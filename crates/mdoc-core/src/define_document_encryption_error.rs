// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ErrorReason, ReaderError};
use thiserror::Error;

/// Fixed draft document-response encryption errors without received evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DocumentEncryptionErrorReason {
    /// This extension requires The edition-2 draft profile.
    #[error("document-response encryption requires the draft profile")]
    DraftProfileRequired,
    /// The parameters or a recognized field has an invalid shape.
    #[error("invalid document-response encryption parameters")]
    InvalidParameters,
    /// The encrypted group list is empty, malformed or exceeds the local count.
    #[error("invalid encrypted document group list")]
    InvalidGroups,
    /// An encrypted group's required fields or types are invalid.
    #[error("invalid encrypted document group")]
    InvalidGroup,
    /// The HPKE encapsulation has the wrong size or SEC1 representation.
    #[error("invalid document-response HPKE encapsulation")]
    InvalidEncapsulation,
    /// The ciphertext is too short to contain the suite's authentication tag.
    #[error("truncated document-response ciphertext")]
    TruncatedCiphertext,
    /// The zero-based identifier does not select a request that included encryption.
    #[error("encrypted document group has no matching request parameters")]
    UnrequestedGroup,
    /// The draft plaintext shape or plain-document array is invalid.
    #[error("invalid encrypted document plaintext")]
    InvalidPlaintext,
}

impl From<DocumentEncryptionErrorReason> for ReaderError {
    fn from(reason: DocumentEncryptionErrorReason) -> Self {
        ErrorReason::DocumentEncryption(reason).into()
    }
}
