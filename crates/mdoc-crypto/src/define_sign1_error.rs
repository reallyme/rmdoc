// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;
/// Fixed detached-signature failures without key, payload or backend diagnostics.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum Sign1ErrorReason {
    /// No exact supported signature/curve pair was authorized.
    #[error("reader signature suite is not allowed")]
    SuiteNotAllowed,
    /// A requested work cap exceeds the reviewed maxima.
    #[error("reader signature limits are invalid")]
    InvalidLimits,
    /// An input cap or the shared provider's bounded work limit was exceeded.
    #[error("reader signature input limit exceeded")]
    InputLimit,
    /// The public-only verification key or its operations/algorithm is invalid.
    #[error("reader signature key rejected")]
    KeyRejected,
    /// The selected ISO container/header/content policy rejected the envelope.
    #[error("reader signature container rejected")]
    ContainerRejected,
    /// The full message did not verify under the selected exact suite/key.
    #[error("reader signature authentication failed")]
    AuthenticationFailed,
    /// A required cryptographic mechanism is unavailable.
    #[error("reader signature provider unavailable")]
    ProviderUnavailable,
    /// The retained primitive evidence contradicted its original request.
    #[error("reader signature provider contract failed")]
    ProviderContract,
}
impl From<Sign1ErrorReason> for crate::CryptoError {
    fn from(reason: Sign1ErrorReason) -> Self {
        crate::CryptoErrorReason::Sign1(reason).into()
    }
}
