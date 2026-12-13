// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    CertificateDetailsError, CertificateDetailsErrorReason, DocumentSignerFieldsError,
    DocumentSignerFieldsErrorReason, IacaProfileError, IacaProfileErrorReason, ReaderServicesError,
    ReaderServicesErrorReason,
};
use ssi_revocation::StatusCheckError;
use thiserror::Error;

/// Fixed signature-provider dispositions without retained backend diagnostics.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CertificateSignatureErrorReason {
    /// The received signature does not authenticate the certificate bytes.
    #[error("certificate signature invalid")]
    Invalid,
    /// The selected provider cannot assess the algorithm or path constraints.
    #[error("certificate signature unsupported")]
    Unsupported,
    /// The provider could not complete its verification contract.
    #[error("certificate signature unavailable")]
    Unavailable,
}

/// Fixed failures while composing certificate fields from actual trusted owners.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CertificateProfileErrorReason {
    /// The selected path did not retain its immutable certificate context.
    #[error("certificate profile context unavailable")]
    ContextUnavailable,
    /// The selected IACA failed its edition-specific root field profile.
    #[error("certificate profile IACA rejected: {0}")]
    Iaca(IacaProfileErrorReason),
    /// The actual document signer failed supported Table B.3 fields.
    #[error("certificate profile signer rejected: {0}")]
    Signer(DocumentSignerFieldsErrorReason),
    /// An original subject, contact or distribution point failed.
    #[error("certificate profile details rejected: {0}")]
    Details(CertificateDetailsErrorReason),
    /// Conditional reader services failed authoritative CA policy.
    #[error("certificate profile reader service rejected: {0}")]
    ReaderService(ReaderServicesErrorReason),
    /// The link inputs do not use one edition and evaluation snapshot.
    #[error("IACA link certificate context mismatch")]
    LinkContextMismatch,
    /// Shared bounded DER parsing rejected the received link certificate.
    #[error("IACA link certificate decoding rejected")]
    LinkDecoding,
    /// A link certificate failed its role-specific original-field profile.
    #[error("IACA link certificate fields rejected: {0}")]
    Link(IacaProfileErrorReason),
    /// The trusted shared signature provider rejected or could not assess the link.
    #[error("IACA link certificate signature failed: {0}")]
    LinkSignature(CertificateSignatureErrorReason),
    /// Mandatory authenticated status did not establish a usable link certificate.
    #[error("IACA link certificate status failed: {0}")]
    LinkStatus(StatusCheckError),
    /// Bounded certificate signature staging could not be reserved.
    #[error("certificate profile allocation failed")]
    AllocationFailed,
}

/// Allocation-free profile composition failure without names or certificate bytes.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct CertificateProfileError {
    reason: CertificateProfileErrorReason,
}

impl CertificateProfileError {
    /// Return the stable nested reason without identifying evidence.
    #[must_use]
    pub const fn reason(self) -> CertificateProfileErrorReason {
        self.reason
    }
}

impl From<CertificateProfileErrorReason> for CertificateProfileError {
    fn from(reason: CertificateProfileErrorReason) -> Self {
        Self { reason }
    }
}

impl From<IacaProfileError> for CertificateProfileError {
    fn from(error: IacaProfileError) -> Self {
        CertificateProfileErrorReason::Iaca(error.reason()).into()
    }
}

impl From<DocumentSignerFieldsError> for CertificateProfileError {
    fn from(error: DocumentSignerFieldsError) -> Self {
        CertificateProfileErrorReason::Signer(error.reason()).into()
    }
}

impl From<CertificateDetailsError> for CertificateProfileError {
    fn from(error: CertificateDetailsError) -> Self {
        CertificateProfileErrorReason::Details(error.reason()).into()
    }
}

impl From<ReaderServicesError> for CertificateProfileError {
    fn from(error: ReaderServicesError) -> Self {
        CertificateProfileErrorReason::ReaderService(error.reason()).into()
    }
}
