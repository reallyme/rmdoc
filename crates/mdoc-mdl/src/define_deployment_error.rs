// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed deployment-composition failures without source records or identity data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DeploymentErrorReason {
    /// The installed snapshot is malformed or uses unsupported selections.
    #[error("deployment configuration is malformed or unsupported")]
    Configuration,
    /// The configured record, message or allocation ceiling was exceeded.
    #[error("deployment configuration exceeds its resource policy")]
    Resource,
    /// Provisioning source and immutable snapshot identity disagree.
    #[error("deployment source does not match trusted provisioning")]
    Source,
    /// A trusted observation is future dated, ineffective or expired.
    #[error("deployment evidence is not current")]
    Freshness,
    /// The selected issuer lacks one unambiguous program qualification.
    #[error("deployment issuer qualification is absent or ambiguous")]
    Qualification,
    /// The actual SSI certificate path or selected key was rejected.
    #[error("deployment certificate trust rejected")]
    Certificate,
    /// Preserve fixed issuer path/status reasons without retaining raw evidence.
    #[error("deployment issuer path rejected: {0}")]
    IssuerPath(mdoc_trust::IssuerTrustErrorReason),
    /// The required deployment source has no available evidence.
    #[error("deployment source is unavailable")]
    Unavailable,
    /// The received credential-status evidence failed authentication.
    #[error("deployment credential status authentication rejected")]
    StatusAuthentication,
    /// Evidence belongs to a different actual source or transaction.
    #[error("deployment capability does not match the authenticated source")]
    Context,
}

/// Allocation-free deployment error with a deterministic public reason.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct DeploymentError {
    reason: DeploymentErrorReason,
}
impl DeploymentError {
    /// Obtain the fixed reason without raw dependency diagnostics.
    #[must_use]
    pub const fn reason(self) -> DeploymentErrorReason {
        self.reason
    }
}
impl From<DeploymentErrorReason> for DeploymentError {
    fn from(reason: DeploymentErrorReason) -> Self {
        Self { reason }
    }
}
impl From<DeploymentError> for crate::ProfileTrustErrorReason {
    fn from(error: DeploymentError) -> Self {
        match error.reason() {
            DeploymentErrorReason::Unavailable => Self::Unavailable,
            DeploymentErrorReason::IssuerPath(reason) => match reason {
                mdoc_trust::IssuerTrustErrorReason::Revoked => Self::Revoked,
                mdoc_trust::IssuerTrustErrorReason::Suspended => Self::Suspended,
                mdoc_trust::IssuerTrustErrorReason::PathIndeterminate => Self::Unavailable,
                mdoc_trust::IssuerTrustErrorReason::UnsupportedIssuerKey => Self::Unsupported,
                _ => Self::Untrusted,
            },
            DeploymentErrorReason::Qualification | DeploymentErrorReason::Certificate => {
                Self::Untrusted
            }
            _ => Self::Contract,
        }
    }
}
