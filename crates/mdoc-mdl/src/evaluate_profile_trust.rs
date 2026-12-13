// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ProfileError, ProfileErrorReason, ProfileKind, ProfileTrustErrorReason};
use mdoc_core::SensitiveBytes;
use ssi_mdoc::MdocCertificatePathValidation;
use zeroize::{Zeroize, ZeroizeOnDrop};
const COUNTRY_BYTES: usize = 2;
const SUBJECT_BYTES: usize = 256;

/// Protected subject metadata derived by a trusted SSI certificate/issuer adapter.
/// Effective jurisdiction is registry/key-bound issuer scope, not a wallet claim.
pub struct MdlIssuerSubject {
    country: SensitiveBytes<COUNTRY_BYTES>,
    certificate_jurisdiction: Option<SensitiveBytes<SUBJECT_BYTES>>,
    effective_jurisdiction: Option<SensitiveBytes<SUBJECT_BYTES>>,
}
impl ZeroizeOnDrop for MdlIssuerSubject {}
impl MdlIssuerSubject {
    /// Protect the actual certificate subject and trusted effective issuer scope.
    /// The resolver must validate assignment, certificate profile and key/registry
    /// binding; this constructor validates only representation and ownership.
    /// # Errors
    /// Returns fixed subject, allocation or local-bound reasons.
    pub fn new(
        country: &str,
        certificate_jurisdiction: Option<&str>,
        effective_jurisdiction: Option<&str>,
    ) -> Result<Self, ProfileError> {
        if country.len() != COUNTRY_BYTES || !country.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(ProfileErrorReason::InvalidIssuerSubject.into());
        }
        fn protect(value: &str) -> Result<SensitiveBytes<SUBJECT_BYTES>, ProfileError> {
            if value.is_empty() || value.len() > SUBJECT_BYTES {
                return Err(ProfileErrorReason::InvalidIssuerSubject.into());
            }
            SensitiveBytes::copy_from_slice(value.as_bytes())
                .map_err(|error| crate::MdlError::from(error).into())
        }
        Ok(Self {
            country: SensitiveBytes::copy_from_slice(country.as_bytes())
                .map_err(crate::MdlError::from)?,
            certificate_jurisdiction: certificate_jurisdiction.map(protect).transpose()?,
            effective_jurisdiction: effective_jurisdiction.map(protect).transpose()?,
        })
    }
    /// Borrow certificate country without case folding.
    /// # Errors
    /// Returns a fixed contract failure for inconsistent protected text.
    pub fn country(&self) -> Result<&str, ProfileError> {
        core::str::from_utf8(self.country.as_slice())
            .map_err(|_| ProfileErrorReason::ProviderContract.into())
    }
    /// Borrow optional exact stateOrProvinceName from the validated signer certificate.
    /// # Errors
    /// Returns a fixed contract failure for inconsistent protected text.
    pub fn certificate_jurisdiction(&self) -> Result<Option<&str>, ProfileError> {
        self.certificate_jurisdiction
            .as_ref()
            .map(|value| {
                core::str::from_utf8(value.as_slice())
                    .map_err(|_| ProfileErrorReason::ProviderContract.into())
            })
            .transpose()
    }
    /// Borrow optional trusted jurisdiction associated with this issuer/key.
    /// # Errors
    /// Returns a fixed contract failure for inconsistent protected text.
    pub fn effective_jurisdiction(&self) -> Result<Option<&str>, ProfileError> {
        self.effective_jurisdiction
            .as_ref()
            .map(|value| {
                core::str::from_utf8(value.as_slice())
                    .map_err(|_| ProfileErrorReason::ProviderContract.into())
            })
            .transpose()
    }
}
/// Time-bounded observation from a trusted registry/status source. End is exclusive.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EvidenceWindow {
    not_before: u64,
    observed_at: u64,
    valid_until: u64,
}
impl EvidenceWindow {
    /// Construct an ordered observation window; source authentication is the provider's job.
    /// # Errors
    /// Returns a fixed provider-contract reason for unordered or empty windows.
    pub fn new(not_before: u64, observed_at: u64, valid_until: u64) -> Result<Self, ProfileError> {
        if not_before >= valid_until || observed_at >= valid_until {
            return Err(ProfileErrorReason::ProviderContract.into());
        }
        Ok(Self {
            not_before,
            observed_at,
            valid_until,
        })
    }
    pub(crate) fn check(&self, now: u64, max_age: u64) -> Result<(), ProfileError> {
        if now < self.not_before {
            return Err(ProfileErrorReason::PolicyNotEffective.into());
        }
        let age = now
            .checked_sub(self.observed_at)
            .ok_or(ProfileErrorReason::FutureEvidence)?;
        if now >= self.valid_until || age > max_age {
            return Err(ProfileErrorReason::StaleEvidence.into());
        }
        Ok(())
    }
}
/// Explicit federal acceptance policy provenance, supplied by a trusted controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FederalAcceptanceBasis {
    /// Current TSA state waiver/list approval under 6 CFR 37.7/37.8.
    TsaWaiver,
    /// Agency policy without TSA waiver/list approval. This does not satisfy the
    /// current `UsRealIdFederalWaiver` profile under 6 CFR 37.8(a). Agency acceptance is additional.
    AgencyPolicy,
}
/// Regulation (EU) 2026/2266 Article 3(2) alternatives; an internal claimset name proves neither.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EuropeanAttestationKind {
    /// Qualified electronic attestation of attributes.
    Qualified,
    /// Public-sector attestation issued by/on behalf of an authentic-source body.
    PublicSectorAuthenticSource,
}
/// Explicit legal recognition basis from trusted deployment policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EuropeanAcceptanceBasis {
    /// Authorized national/early deployment; not automatic cross-border equivalence.
    NationalAcceptance,
    /// Applicable mutual-recognition framework after its actual effective date.
    ApplicableMutualRecognition,
}
/// Program scope validated by a trusted issuer/registry policy, not claimed by the wallet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuerAuthorization {
    /// Authorized ISO mDL document-signer path/profile.
    IsoDocumentSigner,
    /// Authorized issuer for the selected AAMVA 1.6 data profile.
    Aamva1_6,
    /// Qualified US REAL ID issuing authority/program, without a TSA mDL waiver
    /// or federal-agency acceptance conclusion. This is not reader permission.
    UsRealIdIssuer,
    /// Current US state and federal acceptance authorization.
    UsRealId {
        /// Explicit federal basis.
        basis: FederalAcceptanceBasis,
    },
    /// Current European authority, attestation qualification and acceptance basis.
    European {
        /// Attestation qualification actually established by the trust adapter.
        attestation: EuropeanAttestationKind,
        /// Current national or mutual-recognition basis.
        acceptance: EuropeanAcceptanceBasis,
    },
}
/// Protected context exposed only after the exact SSI issuer verification succeeds.
pub struct MdlIssuerProfile {
    subject: MdlIssuerSubject,
    authorization: IssuerAuthorization,
    authority: EvidenceWindow,
    certificate_context: Option<mdoc_trust::SsiIssuerTrustContext>,
}
impl ZeroizeOnDrop for MdlIssuerProfile {}
impl MdlIssuerProfile {
    /// Borrow actual issuer subject/scope metadata, never derived from disclosed values.
    #[must_use]
    pub const fn subject(&self) -> &MdlIssuerSubject {
        &self.subject
    }
    /// Return the trusted controller's program qualification.
    #[must_use]
    pub const fn authorization(&self) -> IssuerAuthorization {
        self.authorization
    }
    /// Actual SSI path/status receipt retained by the deployment adapter.
    #[must_use]
    pub const fn certificate_context(&self) -> Option<&mdoc_trust::SsiIssuerTrustContext> {
        self.certificate_context.as_ref()
    }
    pub(crate) fn check_authority(&self, now: u64, max_age: u64) -> Result<(), ProfileError> {
        self.authority.check(now, max_age)
    }
}
/// Trusted path plus scoped profile context. Owned key/subject data clears on drop.
pub struct ApprovedMdlIssuer {
    path: MdocCertificatePathValidation,
    context: Option<MdlIssuerProfile>,
}
impl Drop for ApprovedMdlIssuer {
    fn drop(&mut self) {
        self.path.public_key.zeroize();
    }
}
impl ZeroizeOnDrop for ApprovedMdlIssuer {}
impl ApprovedMdlIssuer {
    /// Join a real validated path with metadata derived from that same path/issuer registry.
    /// Included self-signed certificates are not trust anchors merely because they arrived
    /// in x5chain. The provider must use configured SSI trust roots and current policy.
    /// # Errors
    /// Returns a fixed contract error for invalid signer/anchor windows.
    pub fn new(
        mut path: MdocCertificatePathValidation,
        subject: MdlIssuerSubject,
        authorization: IssuerAuthorization,
        authority: EvidenceWindow,
    ) -> Result<Self, ProfileError> {
        if path.not_before_unix > path.not_after_unix
            || path.iaca_not_before_unix > path.iaca_not_after_unix
        {
            path.public_key.zeroize();
            return Err(ProfileErrorReason::ProviderContract.into());
        }
        Ok(Self {
            path,
            context: Some(MdlIssuerProfile {
                subject,
                authorization,
                authority,
                certificate_context: None,
            }),
        })
    }
    pub(crate) fn retain_ssi_context(
        mut self,
        context: mdoc_trust::SsiIssuerTrustContext,
    ) -> Result<Self, ProfileError> {
        self.context
            .as_mut()
            .ok_or(ProfileErrorReason::ProviderContract)?
            .certificate_context = Some(context);
        Ok(self)
    }
    pub(crate) fn into_parts(
        mut self,
    ) -> Result<(MdocCertificatePathValidation, MdlIssuerProfile), ProfileError> {
        let context = self
            .context
            .take()
            .ok_or(ProfileErrorReason::ProviderContract)?;
        let path = MdocCertificatePathValidation {
            public_key: core::mem::take(&mut self.path.public_key),
            not_before_unix: self.path.not_before_unix,
            not_after_unix: self.path.not_after_unix,
            iaca_not_before_unix: self.path.iaca_not_before_unix,
            iaca_not_after_unix: self.path.iaca_not_after_unix,
        };
        Ok((path, context))
    }
}
/// SSI certificate/path/profile/issuer-registry adapter boundary.
/// Implementations validate path/profile/revocation at the supplied signing time,
/// current IACA/issuer authorization, subject extraction and scoped acceptance
/// evidence. Raw platform success flags cannot substitute for this resolver.
/// For `UsRealIdFederalWaiver`, bind the selected signer and effective US jurisdiction to a
/// currently approved TSA state/program list entry, effective waiver dates and
/// applicable conditions. Suspended, terminated, unavailable or unassessed
/// approval cannot yield `TsaWaiver`; agency willingness alone is insufficient.
pub trait MdlIssuerTrustProvider {
    /// Resolve the actual received chain for the explicitly selected profile.
    /// Signing time is tentative until SSI authenticates the same payload.
    /// # Errors
    /// Returns fixed trust/service/profile reasons, never dependency text.
    fn validate_issuer(
        &self,
        chain: &[Vec<u8>],
        unverified_signed: u64,
        now: u64,
        profile: ProfileKind,
    ) -> Result<ApprovedMdlIssuer, ProfileTrustErrorReason>;
}
impl core::fmt::Debug for MdlIssuerSubject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlIssuerSubject(REDACTED)")
    }
}
impl core::fmt::Debug for MdlIssuerProfile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlIssuerProfile(REDACTED)")
    }
}
impl core::fmt::Debug for ApprovedMdlIssuer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ApprovedMdlIssuer(REDACTED)")
    }
}
impl core::fmt::Debug for EvidenceWindow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EvidenceWindow(REDACTED)")
    }
}
