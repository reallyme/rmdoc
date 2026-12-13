// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MsoBindingErrorReason, SsiInputErrorReason};
use mdoc_core::ReaderError;
use thiserror::Error;

/// Fixed verification-composition failures, without data or dependency messages.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum VerificationErrorReason {
    /// Atomic coverage, source or authenticated issuer-filter binding failed.
    #[error("reader authenticated request coverage failed: {0}")]
    AuthenticatedCoverage(crate::AuthenticatedCoverageErrorReason),
    /// Exact device signature or actual-source binding failed.
    #[error("reader device signature failed: {0}")]
    DeviceSignature(crate::DeviceSignatureErrorReason),
    /// Device MAC or its exact key/transcript binding failed.
    #[error("reader device MAC failed: {0}")]
    DeviceMac(crate::DeviceMacErrorReason),
    /// Unverified batch/use-case coverage or explicit association policy failed.
    #[error("reader request coverage failed: {0}")]
    RequestCoverage(crate::RequestCoverageErrorReason),
    /// Exact authenticated MSO ownership or actual-input composition failed.
    #[error("reader authenticated MSO binding failed: {0}")]
    MsoBinding(MsoBindingErrorReason),
    /// The exact SSI certificate-path/status policy failed without raw diagnostics.
    #[error("reader issuer certificate trust failed: {0}")]
    IssuerCertificateTrust(mdoc_trust::IssuerTrustError),
    /// The explicit mDL scope failed its selected IACA/signer field profile.
    #[error("reader issuer certificate profile failed: {0}")]
    IssuerCertificateProfile(mdoc_trust::CertificateProfileError),
    /// An mDL-specific certificate scope was selected for another document type.
    #[error("reader issuer certificate scope mismatch")]
    IssuerScopeMismatch,
    /// The configured issuer path/trust resolver rejected its input.
    #[error("reader issuer trust rejected")]
    IssuerTrustRejected,
    /// The supplied issuer signature suite policy is empty, duplicated or unsupported.
    #[error("reader issuer signature policy rejected")]
    IssuerSignaturePolicyRejected,
    /// SSI issuer signature, item-digest or temporal authentication failed.
    #[error("reader issuer authentication failed")]
    IssuerAuthenticationFailed,
    /// Exact received issuer data could not map into the shared SSI input.
    #[error("reader shared issuer input failed: {0}")]
    SsiInput(SsiInputErrorReason),
    /// A supplied parsed component could not provide its checked view.
    #[error("reader integrity model failed: {0}")]
    Reader(ReaderError),
    /// The digest catalog contains no exact namespace for a received item.
    #[error("missing reader issuer digest namespace")]
    MissingNamespace,
    /// The exact namespace contains no received item's digest ID.
    #[error("missing reader issuer item digest")]
    MissingDigestId,
    /// The complete received item did not match its expected fingerprint.
    #[error("reader issuer item digest mismatch")]
    DigestMismatch,
    /// The trusted provider rejected its configured work limit.
    #[error("reader issuer digest crypto limit exceeded")]
    CryptoInputLimit,
    /// The trusted provider could not reserve protected storage.
    #[error("reader issuer digest allocation failed")]
    AllocationFailed,
    /// Provider behavior contradicted the checked algorithm/length contract.
    #[error("reader issuer digest provider contract failed")]
    ProviderContract,
    /// The selected trusted provider failed without caller-safe detail.
    #[error("reader issuer digest provider failed")]
    ProviderFailed,
}

/// Deterministic allocation-free verifier error without disclosed evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct VerificationError {
    reason: VerificationErrorReason,
}

impl VerificationError {
    /// Construct a fixed domain failure.
    #[must_use]
    pub const fn new(reason: VerificationErrorReason) -> Self {
        Self { reason }
    }
    /// Return the stable reason without formatting data.
    #[must_use]
    pub const fn reason(self) -> VerificationErrorReason {
        self.reason
    }
}
impl From<VerificationErrorReason> for VerificationError {
    fn from(reason: VerificationErrorReason) -> Self {
        Self::new(reason)
    }
}
impl From<ReaderError> for VerificationError {
    fn from(reason: ReaderError) -> Self {
        VerificationErrorReason::Reader(reason).into()
    }
}

impl From<SsiInputErrorReason> for VerificationError {
    fn from(reason: SsiInputErrorReason) -> Self {
        VerificationErrorReason::SsiInput(reason).into()
    }
}

impl From<MsoBindingErrorReason> for VerificationError {
    fn from(reason: MsoBindingErrorReason) -> Self {
        VerificationErrorReason::MsoBinding(reason).into()
    }
}
impl From<mdoc_trust::CertificateProfileError> for VerificationError {
    fn from(reason: mdoc_trust::CertificateProfileError) -> Self {
        VerificationErrorReason::IssuerCertificateProfile(reason).into()
    }
}

impl From<crate::RequestCoverageErrorReason> for VerificationError {
    fn from(reason: crate::RequestCoverageErrorReason) -> Self {
        VerificationErrorReason::RequestCoverage(reason).into()
    }
}
