// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::VerificationError;
use thiserror::Error;

/// Fixed failures while upgrading structural coverage to authenticated evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum AuthenticatedCoverageErrorReason {
    /// Coverage, selected routes or association accounting is incomplete.
    #[error("request coverage is not satisfied")]
    CoverageIncomplete,
    /// Peer status, selected routes or actual document assignments are incomplete.
    #[error("authenticated document mapping is incomplete")]
    MappingIncomplete,
    /// An opening/source belongs to another actual session or response.
    #[error("authenticated request coverage context mismatch")]
    ContextMismatch,
    /// The signer has no authority-key identifier for a required issuer filter.
    #[error("authenticated issuer identifier unavailable")]
    IssuerIdentifierMissing,
    /// The actual authenticated signer does not match this requested issuer list.
    #[error("authenticated issuer identifier rejected")]
    IssuerIdentifierRejected,
}
impl From<AuthenticatedCoverageErrorReason> for VerificationError {
    fn from(reason: AuthenticatedCoverageErrorReason) -> Self {
        crate::VerificationErrorReason::AuthenticatedCoverage(reason).into()
    }
}
