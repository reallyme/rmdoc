// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed device-signature composition failures without credential evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DeviceSignatureErrorReason {
    /// The payload belongs to another response-document object.
    #[error("device signature document context mismatch")]
    ContextMismatch,
    /// The response selected another authentication mechanism.
    #[error("device signature mechanism mismatch")]
    WrongMechanism,
    /// The configured signature provider rejected the selected inputs.
    #[error("device signature verification failed: {0}")]
    Crypto(mdoc_crypto::CryptoError),
    /// Provider evidence contradicted the actual requested inputs or suite policy.
    #[error("device signature provider contract failed")]
    ProviderContract,
}
impl From<DeviceSignatureErrorReason> for crate::VerificationError {
    fn from(reason: DeviceSignatureErrorReason) -> Self {
        crate::VerificationErrorReason::DeviceSignature(reason).into()
    }
}
