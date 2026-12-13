// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed device MAC verification reasons without secret keys or message data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DeviceMacErrorReason {
    /// The selected document used a different device authentication mechanism.
    #[error("device MAC mechanism mismatch")]
    WrongMechanism,
    /// The received ISO DeviceMac envelope or protected map has the wrong shape.
    #[error("device MAC wire envelope rejected")]
    InvalidEnvelope,
    /// An agreement key is invalid or does not select the supported P-256 suite.
    #[error("device MAC agreement key rejected")]
    AgreementKeyRejected,
    /// Device MAC requires the reader private key from the active transaction.
    #[error("device MAC reader key missing")]
    ReaderKeyMissing,
    /// The supplied reader key pair differs from the active transcript.
    #[error("device MAC reader key mismatch")]
    ReaderKeyMismatch,
    /// A shared primitive or protection boundary failed.
    #[error("device MAC cryptography failed: {0}")]
    Crypto(mdoc_crypto::CryptoError),
    /// A provider returned evidence or output inconsistent with the operation.
    #[error("device MAC provider contract failed")]
    ProviderContract,
}

impl From<DeviceMacErrorReason> for crate::VerificationError {
    fn from(reason: DeviceMacErrorReason) -> Self {
        crate::VerificationErrorReason::DeviceMac(reason).into()
    }
}
