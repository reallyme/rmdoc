// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::MdlError;
use mdoc_trust::{
    CertificateProfileError, CertificateProfileErrorReason, DocumentSignerFieldsError,
};
use mdoc_verifier::VerificationError;
use thiserror::Error;

/// Fixed disclosure requirement identities; never includes a received field value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileField {
    /// Administrative issue date.
    IssueDate,
    /// Administrative expiry date.
    ExpiryDate,
    /// AAMVA REAL ID compliance claim.
    DhsCompliance,
    /// ISO category array.
    IsoDrivingPrivileges,
    /// AAMVA domestic class array.
    DomesticDrivingPrivileges,
    /// EU category array.
    EuDrivingPrivileges,
    /// Category-specific expiry required by the selected local policy.
    CategoryExpiryDate,
}
/// Trusted-provider rejection reasons, independent of dependency/log text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ProfileTrustErrorReason {
    /// No authorized issuer path/anchor is configured.
    #[error("mDL issuer is untrusted")]
    Untrusted,
    /// The issuer/credential is known revoked.
    #[error("mDL trust evidence is revoked")]
    Revoked,
    /// The selected issuer certificate is authoritatively suspended.
    #[error("mDL trust evidence is suspended")]
    Suspended,
    /// Required policy/registry information cannot be obtained.
    #[error("mDL trust evidence unavailable")]
    Unavailable,
    /// Provider cannot support the selected profile/credential status mechanism.
    #[error("mDL trust mechanism unsupported")]
    Unsupported,
    /// Trusted provider input/output violates its declared contract.
    #[error("mDL trust provider contract failed")]
    Contract,
}
/// Fixed issuer-authenticated profile-policy failures, without identity evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ProfileErrorReason {
    /// Batch policy, profile association or bounded evaluation failed.
    #[error("mDL batch acceptance failed: {0}")]
    BatchAcceptance(crate::BatchAcceptanceErrorReason),
    /// Known mDL interpretation failed.
    #[error("mDL profile input failed: {0}")]
    Mdl(MdlError),
    /// Shared SSI verification failed without raw dependency messages.
    #[error("mDL issuer authentication failed: {0}")]
    Authentication(VerificationError),
    /// The actual selected signer failed its supported certificate-field checks.
    #[error("mDL document signer certificate fields rejected")]
    CertificateFields(DocumentSignerFieldsError),
    /// Selected IACA or original signer details failed the composed field policy.
    #[error("mDL certificate profile rejected")]
    CertificateProfile(CertificateProfileError),
    /// Explicit trusted-service rejection.
    #[error("mDL trust provider failed: {0}")]
    Trust(ProfileTrustErrorReason),
    /// The supplied prepared input and mDL view are different document objects.
    #[error("mDL profile document context mismatch")]
    ContextMismatch,
    /// A trusted output, stored subject or parsed source violates its contract.
    #[error("mDL profile provider contract failed")]
    ProviderContract,
    /// Trusted subject metadata is malformed or exceeds local bounds.
    #[error("invalid mDL trusted issuer subject")]
    InvalidIssuerSubject,
    /// Requested ISO edition differs from the parsed encoding target.
    #[error("mDL profile encoding target mismatch")]
    EncodingTargetMismatch,
    /// A positive current minimum-age claim was not established.
    #[error("mDL minimum age not established")]
    AgeNotEstablished,
    /// Clock conversion is outside the supported calendar/epoch range.
    #[error("mDL policy clock range invalid")]
    ClockRange,
    /// Trusted evidence claims observation in the future.
    #[error("mDL policy evidence is future dated")]
    FutureEvidence,
    /// Trusted registry/status observation exceeds its expiry or configured age.
    #[error("mDL policy evidence is stale")]
    StaleEvidence,
    /// Evidence/current policy is not effective yet.
    #[error("mDL issuer policy is not effective")]
    PolicyNotEffective,
    /// The authority/program qualification does not cover the selected profile.
    #[error("mDL issuer profile authorization missing")]
    WrongAuthorization,
    /// Country is outside the selected jurisdictional profile.
    #[error("mDL profile issuer country not permitted")]
    WrongCountry,
    /// Disclosed country contradicts the actual certificate subject.
    #[error("mDL issuing country does not match issuer")]
    IssuerCountryMismatch,
    /// Disclosed jurisdiction contradicts certificate/effective issuer scope.
    #[error("mDL issuing jurisdiction does not match issuer")]
    IssuerJurisdictionMismatch,
    /// Required data was not disclosed; not proof it is absent on the credential.
    #[error("mDL profile requires disclosure: {0:?}")]
    MissingDisclosure(ProfileField),
    /// Current lane covers issuer claims, not unverified device claims.
    #[error("mDL profile requires device authentication")]
    DeviceAuthenticationRequired,
    /// Administrative issue date is in the future or after the authenticated MSO origin.
    #[error("mDL administrative issue date is invalid")]
    IssueDateInvalid,
    /// Administrative licence expiry has passed under the explicit calendar policy.
    #[error("mDL administrative validity expired")]
    AdministrativelyExpired,
    /// REAL ID policy requires an authenticated F claim.
    #[error("mDL REAL ID compliance requirement failed")]
    RealIdNonCompliant,
    /// Required credential status is unavailable or unknown.
    #[error("mDL credential status required")]
    CredentialStatusRequired,
    /// A trusted provider reports a revoked credential.
    #[error("mDL credential is revoked")]
    CredentialRevoked,
    /// Authoritative administrative status reports a temporarily suspended licence.
    #[error("mDL credential is suspended")]
    CredentialSuspended,
    /// No disclosed, currently dated entitlement matches the requested category/class.
    #[error("mDL has no matching disclosed current entitlement")]
    NoMatchingEntitlement,
    /// Multiple active entries need an explicit jurisdictional disambiguation.
    #[error("ambiguous mDL driving entitlement")]
    AmbiguousEntitlement,
    /// Jurisdictional applicability of the selected category/class was not assessed.
    #[error("mDL driving entitlement requires assessment")]
    EntitlementUnassessed,
    /// The trusted class/category evaluator denies the requested use.
    #[error("mDL driving entitlement denies requested use")]
    EntitlementDenied,
    /// A code, restriction, endorsement or administrative text was not assessed.
    #[error("mDL driving constraints require assessment")]
    ConstraintsUnassessed,
    /// A trusted jurisdictional constraint evaluator denies the requested use.
    #[error("mDL driving constraints deny requested use")]
    ConstraintDenied,
    /// A category/class request is empty, oversized or incompatible with this profile.
    #[error("invalid mDL driving criterion")]
    InvalidDrivingCriterion,
}
/// Allocation-free profile error, with stable typed reasons for SDK consumers.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct ProfileError {
    reason: ProfileErrorReason,
}
impl ProfileError {
    /// Obtain the fixed reason without formatting protected evidence.
    #[must_use]
    pub const fn reason(self) -> ProfileErrorReason {
        self.reason
    }
}
impl From<ProfileErrorReason> for ProfileError {
    fn from(reason: ProfileErrorReason) -> Self {
        Self { reason }
    }
}
impl From<MdlError> for ProfileError {
    fn from(reason: MdlError) -> Self {
        ProfileErrorReason::Mdl(reason).into()
    }
}
impl From<crate::MdlErrorReason> for ProfileError {
    fn from(reason: crate::MdlErrorReason) -> Self {
        Self::from(MdlError::from(reason))
    }
}
impl From<VerificationError> for ProfileError {
    fn from(reason: VerificationError) -> Self {
        ProfileErrorReason::Authentication(reason).into()
    }
}
impl From<DocumentSignerFieldsError> for ProfileError {
    fn from(reason: DocumentSignerFieldsError) -> Self {
        ProfileErrorReason::CertificateFields(reason).into()
    }
}
impl From<CertificateProfileError> for ProfileError {
    fn from(reason: CertificateProfileError) -> Self {
        match reason.reason() {
            CertificateProfileErrorReason::Signer(signer) => {
                ProfileErrorReason::CertificateFields(signer.into()).into()
            }
            _ => ProfileErrorReason::CertificateProfile(reason).into(),
        }
    }
}
impl From<ProfileTrustErrorReason> for ProfileError {
    fn from(reason: ProfileTrustErrorReason) -> Self {
        ProfileErrorReason::Trust(reason).into()
    }
}
