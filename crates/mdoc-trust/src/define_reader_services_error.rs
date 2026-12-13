// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use ssi_x509::{
    GeneralNameSyntaxErrorReason,
    projections::{ProjectionError, ProjectionErrorReason},
};
use thiserror::Error;

/// Fixed failures from the deployment's trusted issuing-CA service registry.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ReaderCaServiceErrorReason {
    /// The trusted source could not provide a decision at this snapshot.
    #[error("reader CA service policy unavailable")]
    Unavailable,
    /// The source cannot assess this issuing CA or certificate profile.
    #[error("reader CA service policy unsupported")]
    Unsupported,
    /// The trusted source explicitly rejected the requested policy context.
    #[error("reader CA service policy rejected")]
    Rejected,
}

/// Conditional reader certificate service-profile failures without identifiers.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ReaderServicesErrorReason {
    /// The trusted issuing-CA service registry failed with a fixed reason.
    #[error("reader CA service provider failed")]
    Provider(ReaderCaServiceErrorReason),
    /// No authoritative decision about the conditional requirement is available.
    #[error("reader CA service policy unassessed")]
    Unassessed,
    /// A configured service endpoint violates this adapter's bounded contract.
    #[error("reader CA service provider contract failed")]
    ProviderContract,
    /// The selected immutable credential lacks its required actual chain context.
    #[error("reader credential context invalid")]
    CredentialContext,
    /// The shared lossless view rejected the original certificate fields.
    #[error("reader certificate access projection rejected")]
    Projection(ProjectionErrorReason),
    /// A declared OCSP method uses an empty URI or another GeneralName form.
    #[error("reader certificate OCSP location rejected")]
    InvalidAccessLocation,
    /// A nonempty declared OCSP URI failed the shared syntax contract.
    #[error("reader certificate OCSP URI syntax rejected")]
    AccessLocationSyntax(GeneralNameSyntaxErrorReason),
    /// An offered CA OCSP service has no corresponding certificate AIA endpoint.
    #[error("required reader certificate OCSP endpoint missing")]
    RequiredEndpointMissing,
    /// The certificate advertises OCSP while trusted policy says none is offered.
    #[error("reader certificate OCSP policy contradicts metadata")]
    ContradictoryPolicy,
}

/// Allocation-free conditional certificate-profile error for mobile adapters.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct ReaderServicesError {
    reason: ReaderServicesErrorReason,
}
impl ReaderServicesError {
    /// Return only the stable reason, without endpoints or certificate contents.
    #[must_use]
    pub const fn reason(self) -> ReaderServicesErrorReason {
        self.reason
    }
}
impl From<ReaderServicesErrorReason> for ReaderServicesError {
    fn from(reason: ReaderServicesErrorReason) -> Self {
        Self { reason }
    }
}
impl From<ReaderCaServiceErrorReason> for ReaderServicesError {
    fn from(reason: ReaderCaServiceErrorReason) -> Self {
        ReaderServicesErrorReason::Provider(reason).into()
    }
}

impl From<ProjectionError> for ReaderServicesError {
    fn from(error: ProjectionError) -> Self {
        ReaderServicesErrorReason::Projection(error.reason).into()
    }
}
