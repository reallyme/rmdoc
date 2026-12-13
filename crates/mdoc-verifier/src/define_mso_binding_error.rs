// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed authenticated-MSO composition failures without identity or key material.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum MsoBindingErrorReason {
    /// The selected public key exceeds this SSI P-256 bridge's local storage cap.
    #[error("issuer verification key exceeds local limit")]
    IssuerKeyLimit,
    /// A protected key copy could not be reserved before transfer to SSI/COSE.
    #[error("issuer verification key allocation failed")]
    AllocationFailed,
    /// Shared exact-algorithm verification rejected the original issuer envelope.
    #[error("exact issuer MSO authentication failed")]
    PayloadAuthenticationFailed,
    /// Raw authenticated document identity disagrees with the actual SSI input.
    #[error("authenticated issuer MSO document mismatch")]
    DocumentMismatch,
}
