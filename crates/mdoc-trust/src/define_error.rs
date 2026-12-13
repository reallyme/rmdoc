// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed issuer-path failures without certificates, names, keys or dependency text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum IssuerTrustErrorReason {
    /// Required explicit PKIX, purpose or certificate-status policy was weakened.
    #[error("issuer certificate trust configuration rejected")]
    ConfigurationRejected,
    /// No authoritative certificate-status source or bounded policy was supplied.
    #[error("issuer certificate status policy rejected")]
    StatusPolicyRejected,
    /// The trusted presentation instant could not be obtained.
    #[error("issuer presentation clock unavailable")]
    ClockUnavailable,
    /// The path configuration does not use the actual tentative MSO signing time.
    #[error("issuer certificate evaluation time mismatch")]
    SigningTimeMismatch,
    /// A supplied time is invalid or the tentative signing time is in the future.
    #[error("invalid issuer certificate evaluation time")]
    InvalidTime,
    /// A received issuerAuth chain includes a configured trust anchor.
    #[error("issuer certificate chain includes configured anchor")]
    PresentedTrustAnchor,
    /// A certificate or chain count/size failed its bounded shared DER boundary.
    #[error("issuer certificate decoding rejected")]
    CertificateRejected,
    /// Shared path validation conclusively rejected every candidate.
    #[error("issuer certificate path rejected")]
    PathRejected,
    /// Shared path validation could not establish trust.
    #[error("issuer certificate path indeterminate")]
    PathIndeterminate,
    /// Shared path/status evaluation failed before producing a decision.
    #[error("issuer certificate evaluator failed")]
    EvaluationFailed,
    /// Certificate revocation is conclusive and cannot be waived by freshness policy.
    #[error("issuer certificate revoked")]
    Revoked,
    /// Certificate suspension is conclusive.
    #[error("issuer certificate suspended")]
    Suspended,
    /// Selected IACA is not valid at the trusted presentation time.
    #[error("issuer trust anchor is not current")]
    AnchorNotCurrent,
    /// The selected path/evidence does not bind to the actual inputs/configuration.
    #[error("issuer certificate path context mismatch")]
    PathContextMismatch,
    /// This SSI issuer bridge supports only an uncompressed P-256 signing key.
    #[error("unsupported issuer certificate key")]
    UnsupportedIssuerKey,
    /// Explicit ISO mDL country/jurisdiction linkage or DS key purpose failed.
    #[error("issuer certificate mDL policy rejected")]
    MdlPolicyRejected,
    /// A bounded staging allocation could not be reserved.
    #[error("issuer certificate allocation failed")]
    AllocationFailed,
    /// An owned resolution was already consumed or contradicted its contract.
    #[error("issuer certificate provider contract failed")]
    ProviderContract,
}

/// Allocation-free issuer trust error suitable for deterministic mobile mapping.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct IssuerTrustError {
    reason: IssuerTrustErrorReason,
}
impl IssuerTrustError {
    /// Return only the stable reason.
    #[must_use]
    pub const fn reason(self) -> IssuerTrustErrorReason {
        self.reason
    }
}
impl From<IssuerTrustErrorReason> for IssuerTrustError {
    fn from(reason: IssuerTrustErrorReason) -> Self {
        Self { reason }
    }
}
