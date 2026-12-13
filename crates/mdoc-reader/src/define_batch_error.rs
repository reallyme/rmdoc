// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ExchangeError;
use mdoc_core::ReaderError;
use mdoc_crypto::DocumentOpenError;
use mdoc_mdl::ProfileError;
use mdoc_proximity::{ReaderRequestSigningError, SessionErrorReason};
use mdoc_trust::IssuerTrustError;
use mdoc_verifier::{VerificationError, VerificationErrorReason};
use rmdoc_proto_codec::v1::BatchVerificationErrorReason as Reason;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum BatchOperationError {
    #[error("aggregate exchange failed")]
    Exchange(#[from] ExchangeError),
    #[error("aggregate wire rejected")]
    Wire(#[from] ReaderError),
    #[error("aggregate authentication rejected")]
    Authentication(#[from] VerificationError),
    #[error("aggregate profile rejected")]
    Profile(#[from] ProfileError),
    #[error("aggregate encrypted response rejected")]
    Opening(#[from] DocumentOpenError),
    #[error("aggregate trusted clock unavailable")]
    Clock(#[from] IssuerTrustError),
    #[error("aggregate reader authentication rejected")]
    Signing(#[from] ReaderRequestSigningError),
    #[error("aggregate mDL model rejected")]
    Mdl(#[from] mdoc_mdl::MdlError),
    #[error("aggregate source assignment rejected")]
    Mapping,
    #[error("aggregate plain-document assignment is ambiguous")]
    AmbiguousMapping,
    #[error("aggregate resource limit exceeded")]
    Resource,
}
impl BatchOperationError {
    pub(crate) fn reason(&self) -> Reason {
        match self {
            Self::Exchange(ExchangeError::Session(error))
                if matches!(error.reason(), SessionErrorReason::Response(_)) =>
            {
                Reason::InvalidDocument
            }
            Self::Exchange(
                ExchangeError::Session(_)
                | ExchangeError::NoResponse
                | ExchangeError::PeerSessionFailure(_),
            ) => Reason::SessionFailed,
            Self::Exchange(ExchangeError::HolderStatus(_)) => Reason::HolderRejectedRequest,
            Self::Exchange(
                ExchangeError::UnsupportedRequest | ExchangeError::SessionProfileMismatch,
            ) => Reason::UnsupportedRequest,
            Self::Exchange(_) | Self::Wire(_) => Reason::InvalidDocument,
            Self::Mapping => Reason::MappingRejected,
            Self::AmbiguousMapping => Reason::AmbiguousResponse,
            Self::Authentication(error) => match error.reason() {
                VerificationErrorReason::AllocationFailed => Reason::ResourceLimit,
                VerificationErrorReason::RequestCoverage(_)
                | VerificationErrorReason::AuthenticatedCoverage(_) => Reason::MappingRejected,
                _ => Reason::AuthenticationFailed,
            },
            Self::Profile(error) => match error.reason() {
                mdoc_mdl::ProfileErrorReason::BatchAcceptance(
                    mdoc_mdl::BatchAcceptanceErrorReason::ResourceLimit,
                ) => Reason::ResourceLimit,
                mdoc_mdl::ProfileErrorReason::Mdl(error) => mdl_reason(error),
                _ => Reason::ProfileRejected,
            },
            Self::Mdl(error) => mdl_reason(*error),
            Self::Opening(error)
                if error.reason() == mdoc_crypto::DocumentOpenErrorReason::InputLimit =>
            {
                Reason::ResourceLimit
            }
            Self::Opening(_) | Self::Clock(_) | Self::Signing(_) => Reason::AuthenticationFailed,
            Self::Resource => Reason::ResourceLimit,
        }
    }
}

fn mdl_reason(error: mdoc_mdl::MdlError) -> Reason {
    match error.reason() {
        mdoc_mdl::MdlErrorReason::AllocationFailed
        | mdoc_mdl::MdlErrorReason::ResourceLimit
        | mdoc_mdl::MdlErrorReason::LengthOverflow => Reason::ResourceLimit,
        _ => Reason::ProfileRejected,
    }
}
