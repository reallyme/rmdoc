// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ReaderCaServiceErrorReason;
use ssi_x509::{
    GeneralNameSyntaxErrorReason,
    projections::{ProjectionError, ProjectionErrorReason},
};
use thiserror::Error;

/// Fixed failures for additional lossless ISO certificate-field checks.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CertificateDetailsErrorReason {
    /// Shared bounded DER/name projection rejected the selected original encoding.
    #[error("certificate field projection rejected")]
    Projection(ProjectionErrorReason),
    /// A subject attribute uses an encoding outside the selected mDL profile.
    #[error("certificate subject encoding rejected")]
    SubjectEncoding,
    /// A required subject attribute is absent, empty, ambiguous or syntactically invalid.
    #[error("certificate subject value rejected")]
    SubjectValue,
    /// A required issuer-contact extension is absent.
    #[error("certificate issuer contact missing")]
    IssuerContactMissing,
    /// A present contact extension has no nonempty mailbox or URI choice.
    #[error("certificate issuer contact rejected")]
    IssuerContactRejected,
    /// A present contact has invalid or unsupported shared mailbox/URI syntax.
    #[error("certificate issuer contact syntax rejected")]
    IssuerContactSyntax(GeneralNameSyntaxErrorReason),
    /// The required noncritical CRL extension is absent or empty.
    #[error("certificate CRL extension rejected")]
    CrlExtension,
    /// A distribution point carries reasons or cRLIssuer, even a zero reason mask.
    #[error("certificate CRL fields forbidden")]
    CrlForbiddenFields,
    /// This reader lane supports only fullName distribution points containing URIs.
    #[error("certificate CRL name form unsupported")]
    UnsupportedCrlName,
    /// A required CRL URI choice is empty.
    #[error("certificate CRL URI rejected")]
    CrlUri,
    /// A nonempty CRL URI failed the shared syntax contract.
    #[error("certificate CRL URI syntax rejected")]
    CrlUriSyntax(GeneralNameSyntaxErrorReason),
    /// The trusted issuing-authority policy could not supply an assessment.
    #[error("certificate issuing authority policy failed")]
    IssuingPolicy(ReaderCaServiceErrorReason),
    /// An authoritative source did not classify the reader's actual issuing CA.
    #[error("certificate issuing authority unassessed")]
    IssuingAuthorityUnassessed,
    /// The sealed credential did not provide its actual selected leaf/issuer pair.
    #[error("certificate credential context unavailable")]
    CredentialContext,
}

/// Allocation-free, non-identifying additional certificate-field error.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct CertificateDetailsError {
    reason: CertificateDetailsErrorReason,
}
impl CertificateDetailsError {
    /// Return the fixed reason without retaining names, locations or DER bytes.
    #[must_use]
    pub const fn reason(self) -> CertificateDetailsErrorReason {
        self.reason
    }
}
impl From<CertificateDetailsErrorReason> for CertificateDetailsError {
    fn from(reason: CertificateDetailsErrorReason) -> Self {
        Self { reason }
    }
}
impl From<ProjectionError> for CertificateDetailsError {
    fn from(error: ProjectionError) -> Self {
        CertificateDetailsErrorReason::Projection(error.reason).into()
    }
}
