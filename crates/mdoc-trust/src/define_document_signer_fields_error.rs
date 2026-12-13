// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_signing_certificate::SigningCertificateErrorReason;
use thiserror::Error;

/// Fixed supported document-signer field failures without certificate contents.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DocumentSignerFieldsErrorReason {
    /// The actual trust context did not select the ISO mDL purpose/linkage scope.
    #[error("document signer requires explicit mDL scope")]
    ScopeRejected,
    /// Shared certificate policy did not require a positive, nonzero leaf serial.
    #[error("document signer serial policy rejected")]
    ConfigurationRejected,
    /// This field lane supports direct issuance by the selected configured IACA.
    /// Indirect or IACA-link paths require their own complete profile evaluation.
    #[error("document signer IACA path unsupported")]
    UnsupportedIacaPath,
    /// The required nonempty commonName projection is missing.
    #[error("document signer subject rejected")]
    SubjectRejected,
    /// Certificate duration exceeds the document signer profile's 457-day maximum.
    #[error("document signer validity rejected")]
    ValidityRejected,
    /// Certificate signature is outside the permitted ECDSA profile.
    #[error("document signer signature profile rejected")]
    SignatureRejected,
    /// Key usage lacks digitalSignature or permits a forbidden operation.
    #[error("document signer key usage rejected")]
    KeyUsageRejected,
    /// Required extension presence or normative criticality is wrong.
    #[error("document signer extensions rejected")]
    ExtensionRejected,
    /// SKI construction or actual issuer SKI/leaf AKI linkage failed.
    #[error("document signer key identifiers rejected")]
    KeyIdentifierRejected,
    /// The required CRL URI projection is absent or empty.
    #[error("document signer CRL pointer rejected")]
    RevocationPointerRejected,
    /// The mandatory issuerAlternativeName extension is missing.
    /// This reason does not assert that a present extension has valid contact values.
    #[error("document signer issuer contact extension missing")]
    IssuerContactExtensionMissing,
    /// A sealed trust context did not supply its required actual selected path.
    #[error("document signer provider contract failed")]
    ProviderContract,
}

/// Allocation-free supported-field error suitable for deterministic mobile mapping.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct DocumentSignerFieldsError {
    reason: DocumentSignerFieldsErrorReason,
}
impl DocumentSignerFieldsError {
    /// Return the stable non-identifying failure reason.
    #[must_use]
    pub const fn reason(self) -> DocumentSignerFieldsErrorReason {
        self.reason
    }
}
impl From<DocumentSignerFieldsErrorReason> for DocumentSignerFieldsError {
    fn from(reason: DocumentSignerFieldsErrorReason) -> Self {
        Self { reason }
    }
}
impl From<SigningCertificateErrorReason> for DocumentSignerFieldsError {
    fn from(reason: SigningCertificateErrorReason) -> Self {
        use DocumentSignerFieldsErrorReason as Reason;
        use SigningCertificateErrorReason as Shared;
        let reason = match reason {
            Shared::SubjectRejected => Reason::SubjectRejected,
            Shared::ValidityRejected => Reason::ValidityRejected,
            Shared::SignatureRejected => Reason::SignatureRejected,
            Shared::KeyUsageRejected => Reason::KeyUsageRejected,
            Shared::ExtensionRejected => Reason::ExtensionRejected,
            Shared::KeyIdentifierRejected => Reason::KeyIdentifierRejected,
            Shared::RevocationPointerRejected => Reason::RevocationPointerRejected,
            Shared::ProviderContract => Reason::ProviderContract,
        };
        reason.into()
    }
}
