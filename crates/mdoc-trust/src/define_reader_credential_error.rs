// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::IssuerTrustError;
use thiserror::Error;

/// Fixed reader credential failures without certificate or provider diagnostics.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ReaderCredentialErrorReason {
    /// Shared path/current-status validation failed with its precise typed reason.
    #[error("reader credential certificate path rejected")]
    CertificatePath(IssuerTrustError),
    /// The deployment did not select the explicit reader-purpose/serial policy.
    #[error("reader credential configuration rejected")]
    ConfigurationRejected,
    /// The required common name in the reader certificate subject is absent or empty.
    #[error("reader certificate subject rejected")]
    SubjectRejected,
    /// Certificate duration exceeds the selected reader profile's maximum.
    #[error("reader credential validity rejected")]
    ValidityRejected,
    /// The certificate signature algorithm is outside the reader profile.
    #[error("reader credential signature profile rejected")]
    SignatureRejected,
    /// Key usage contains a forbidden operation or lacks digitalSignature.
    #[error("reader credential key usage rejected")]
    KeyUsageRejected,
    /// A required extension or normative criticality is missing or wrong.
    #[error("reader credential extensions rejected")]
    ExtensionRejected,
    /// SKI construction or actual parent/leaf key-identifier linkage failed.
    #[error("reader credential key identifiers rejected")]
    KeyIdentifierRejected,
    /// The required CRL distribution-point URI projection is absent.
    #[error("reader credential revocation pointer rejected")]
    RevocationPointerRejected,
    /// A validated path did not supply its required selected leaf/parent context.
    #[error("reader credential provider contract failed")]
    ProviderContract,
}

/// Allocation-free credential resolution error with deterministic reader mapping.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct ReaderCredentialError {
    reason: ReaderCredentialErrorReason,
}
impl ReaderCredentialError {
    /// Return only the stable reason without rendering certificate evidence.
    #[must_use]
    pub const fn reason(self) -> ReaderCredentialErrorReason {
        self.reason
    }
}
impl From<ReaderCredentialErrorReason> for ReaderCredentialError {
    fn from(reason: ReaderCredentialErrorReason) -> Self {
        Self { reason }
    }
}
impl From<IssuerTrustError> for ReaderCredentialError {
    fn from(reason: IssuerTrustError) -> Self {
        ReaderCredentialErrorReason::CertificatePath(reason).into()
    }
}
