// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AgeConclusion, CategoryDatePolicy, CredentialFreshnessPolicy, DrivingCriterion,
    MdlCredentialStatusProvider, MdlDocument, MdlDrivingConstraintPolicy, MdlIssuerProfile,
    MdlIssuerTrustProvider, MdlPolicyClock, ProfileError, ProfileErrorReason,
    ProfileTrustErrorReason, StatusAssurance,
};
use mdoc_crypto::Sign1Suite;
use mdoc_verifier::{SsiAuthenticatedIssuer, SsiIssuerInput, authenticate_ssi_issuer_input};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Explicitly selected data/profile policy; never inferred from a namespace alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileKind {
    /// 2021 issuer-attribute interpretation and validity policy.
    Iso2021,
    /// Edition-2 DIS issuer-attribute lane; device claims require separate proof.
    Edition2Draft,
    /// AAMVA 1.6 disclosed data/profile policy.
    Aamva1_6,
    /// Authenticated compliant US issuer claims, without federal waiver acceptance.
    UsRealId,
    /// 2021 REAL ID issuer claims plus current TSA state-program waiver/list
    /// approval under 6 CFR 37.8. No reader/operator certification is implied.
    UsRealIdFederalWaiver,
    /// Regulation (EU) 2026/2266 data, qualification, recognition, status and entitlement policy.
    European2026,
}
/// Concrete purpose and its required evidence, independent of holder authentication.
pub enum ProfilePurpose<'a> {
    /// Current administrative validity and selected regional identity policy.
    Identification,
    /// Establish at least this age from authenticated, monotone true attestations.
    AgeAtLeast {
        /// Requested age, from 00 through 99.
        threshold: u8,
    },
    /// Assess a specific class/category with every applicable constraint.
    Driving {
        /// Requested class/category and its jurisdictional representation.
        criterion: DrivingCriterion<'a>,
        /// Explicit category-date requirement; European expiry is always mandatory.
        category_dates: CategoryDatePolicy,
    },
}
/// Immutable local policy. All freshness choices are explicit; there is no default.
pub struct MdlProfilePolicy<'a> {
    kind: ProfileKind,
    purpose: ProfilePurpose<'a>,
    authority_max_age: u64,
    freshness: CredentialFreshnessPolicy,
}
impl<'a> MdlProfilePolicy<'a> {
    /// Select the exact profile/purpose, authority age bound and credential freshness.
    #[must_use]
    pub const fn new(
        kind: ProfileKind,
        purpose: ProfilePurpose<'a>,
        authority_max_age_seconds: u64,
        freshness: CredentialFreshnessPolicy,
    ) -> Self {
        Self {
            kind,
            purpose,
            authority_max_age: authority_max_age_seconds,
            freshness,
        }
    }
    /// Return selected profile metadata, without credential data.
    #[must_use]
    pub const fn kind(&self) -> ProfileKind {
        self.kind
    }
    /// Borrow the actual selected purpose/criterion.
    #[must_use]
    pub const fn purpose(&self) -> &ProfilePurpose<'a> {
        &self.purpose
    }
    pub(crate) const fn authority_max_age(&self) -> u64 {
        self.authority_max_age
    }
    pub(crate) const fn freshness(&self) -> CredentialFreshnessPolicy {
        self.freshness
    }
}
/// Opaque issuer-authenticated claims for the exact mDL/prepared-input objects.
/// Status and constraint services receive this type rather than unverified flags.
/// Holder/session/device authentication and general ISO conformance remain separate.
///
/// The actual prepared input must remain alive:
/// ```compile_fail
/// use mdoc_mdl::{
///     MdlCredentialStatusProvider, MdlDocument, MdlDrivingConstraintPolicy,
///     MdlIssuerTrustProvider, MdlPolicyClock, MdlProfilePolicy, MdlProfileReceipt, ProfileError,
///     verify_mdl_profile,
/// };
/// use mdoc_verifier::prepare_ssi_issuer_input;
/// fn invalid_input<'a>(
///     mdl: &'a MdlDocument<'a>,
///     policy: &'a MdlProfilePolicy<'a>,
///     clock: &impl MdlPolicyClock,
///     trust: &impl MdlIssuerTrustProvider,
///     status: &impl MdlCredentialStatusProvider,
///     rules: &impl MdlDrivingConstraintPolicy,
/// ) -> Result<MdlProfileReceipt<'a>, ProfileError> {
///     let input = prepare_ssi_issuer_input(mdl.document())?;
///     verify_mdl_profile(mdl, &input, policy, clock, trust, status, rules)
/// }
/// ```
pub struct AuthenticatedMdlClaims<'a> {
    mdl: &'a MdlDocument<'a>,
    authentication: SsiAuthenticatedIssuer<'a, MdlIssuerProfile>,
}
impl ZeroizeOnDrop for AuthenticatedMdlClaims<'_> {}
impl<'a> AuthenticatedMdlClaims<'a> {
    /// Borrow the actual original mDL view. Receipt scope covers issuer claims only.
    #[must_use]
    pub const fn mdl(&self) -> &'a MdlDocument<'a> {
        self.mdl
    }
    /// Exact authenticated issuerAuth payload, including the received MSO wrapper.
    #[must_use]
    pub fn issuer_auth_payload(&self) -> &[u8] {
        self.authentication.verified_document().signed_mso_cbor()
    }
    /// Borrow SSI's authenticated MSO for existing status/validity services.
    #[must_use]
    pub fn authenticated_mso(&self) -> &ssi_mdoc::MobileSecurityObject {
        self.authentication
            .verified_document()
            .mobile_security_object()
    }
    /// Borrow subject, qualification and authority evidence from the exact trust callback.
    #[must_use]
    pub const fn issuer_profile(&self) -> &MdlIssuerProfile {
        self.authentication.context()
    }
}
/// Successful issuer-claim policy assessment, retaining actual policy/input owners.
/// This is not a full reader/holder result, a certification or blanket legal acceptance.
/// Freshness is assessed at the retained evaluation time, not indefinitely thereafter.
///
/// A receipt retains the actual selected policy:
/// ```compile_fail
/// use mdoc_mdl::{
///     CredentialFreshnessPolicy, MdlCredentialStatusProvider, MdlDocument,
///     MdlDrivingConstraintPolicy, MdlIssuerTrustProvider, MdlPolicyClock, MdlProfilePolicy,
///     MdlProfileReceipt, ProfileError, ProfileKind, ProfilePurpose, verify_mdl_profile,
/// };
/// use mdoc_verifier::SsiIssuerInput;
/// fn invalid_policy<'a>(
///     mdl: &'a MdlDocument<'a>,
///     input: &'a SsiIssuerInput<'a>,
///     clock: &impl MdlPolicyClock,
///     trust: &impl MdlIssuerTrustProvider,
///     status: &impl MdlCredentialStatusProvider,
///     rules: &impl MdlDrivingConstraintPolicy,
/// ) -> Result<MdlProfileReceipt<'a>, ProfileError> {
///     let policy = MdlProfilePolicy::new(
///         ProfileKind::Iso2021,
///         ProfilePurpose::Identification,
///         60,
///         CredentialFreshnessPolicy::RequireStatus {
///             max_age_seconds: 60,
///         },
///     );
///     verify_mdl_profile(mdl, input, &policy, clock, trust, status, rules)
/// }
/// ```
pub struct MdlProfileReceipt<'a> {
    claims: AuthenticatedMdlClaims<'a>,
    policy: &'a MdlProfilePolicy<'a>,
    evaluated_at: u64,
    status: StatusAssurance,
    status_evidence: crate::CredentialStatusEvidence,
    age: bool,
}
impl Drop for MdlProfileReceipt<'_> {
    fn drop(&mut self) {
        self.evaluated_at.zeroize();
        self.age.zeroize();
    }
}
impl ZeroizeOnDrop for MdlProfileReceipt<'_> {}
impl<'a> MdlProfileReceipt<'a> {
    /// Borrow the exact issuer-authenticated claims and their document context.
    #[must_use]
    pub const fn claims(&self) -> &AuthenticatedMdlClaims<'a> {
        &self.claims
    }
    /// Borrow the actual policy object; it cannot change while this receipt is live.
    #[must_use]
    pub const fn policy(&self) -> &'a MdlProfilePolicy<'a> {
        self.policy
    }
    /// Copy the trusted evaluation snapshot; this is not a perpetual acceptance lease.
    #[must_use]
    pub const fn evaluated_at(&self) -> u64 {
        self.evaluated_at
    }
    /// Report whether status was checked or only a short-lived technical window allowed.
    #[must_use]
    pub const fn status_assurance(&self) -> StatusAssurance {
        self.status
    }
    /// Borrow the protected administrative/status observation and source metadata.
    #[must_use]
    pub const fn status_evidence(&self) -> &crate::CredentialStatusEvidence {
        &self.status_evidence
    }
    /// Return any established positive minimum-age conclusion in its authenticated context.
    #[must_use]
    pub const fn age_conclusion(&self) -> Option<AgeConclusion> {
        if self.age {
            Some(AgeConclusion::AtLeastRequested)
        } else {
            None
        }
    }
}
/// Authenticate issuer claims through SSI and evaluate explicit mDL profile policy.
///
/// Issuer authentication uses the explicit signature suite policy (ES256/P-256,
/// ES384/P-384 or ES512/P-521) and binds the resolver's key to the actual signer
/// certificate. Trusted services own path, registry and status interpretation and
/// jurisdictional rules; Rust retains the exact received document, provider
/// context and selected policy. No app or hardware success flag can mint the
/// authentication or policy result.
///
/// The prepared input must outlive this operation's returned profile receipt:
/// ```compile_fail
/// use mdoc_crypto::Sign1Suite;
/// use mdoc_mdl::{
///     MdlCredentialStatusProvider, MdlDocument, MdlDrivingConstraintPolicy,
///     MdlIssuerTrustProvider, MdlPolicyClock, MdlProfilePolicy, MdlProfileReceipt, ProfileError,
///     verify_mdl_profile,
/// };
/// use mdoc_verifier::SsiIssuerInput;
/// fn invalid<'a>(
///     mdl: &'a MdlDocument<'a>,
///     input: SsiIssuerInput<'a>,
///     policy: &'a MdlProfilePolicy<'a>,
///     clock: &impl MdlPolicyClock,
///     trust: &impl MdlIssuerTrustProvider,
///     status: &impl MdlCredentialStatusProvider,
///     rules: &impl MdlDrivingConstraintPolicy,
/// ) -> Result<MdlProfileReceipt<'a>, ProfileError> {
///     verify_mdl_profile(
///         mdl,
///         &input,
///         policy,
///         &[Sign1Suite::Es384P384],
///         clock,
///         trust,
///         status,
///         rules,
///     )
/// }
/// ```
/// # Errors
/// Returns fixed suite, original-certificate/key, authentication, trust, time,
/// disclosure or driving-constraint reasons.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit suite, issuer, status, clock and driving capabilities are independent policies"
)]
pub fn verify_mdl_profile<'a>(
    mdl: &'a MdlDocument<'a>,
    input: &'a SsiIssuerInput<'a>,
    policy: &'a MdlProfilePolicy<'a>,
    issuer_suites: &[Sign1Suite],
    clock: &impl MdlPolicyClock,
    trust: &impl MdlIssuerTrustProvider,
    status: &impl MdlCredentialStatusProvider,
    constraints: &impl MdlDrivingConstraintPolicy,
) -> Result<MdlProfileReceipt<'a>, ProfileError> {
    verify_profile(
        mdl,
        input,
        policy,
        issuer_suites,
        clock,
        trust,
        status,
        constraints,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit suite, issuer, status, clock and driving capabilities are independent policies"
)]
fn verify_profile<'a>(
    mdl: &'a MdlDocument<'a>,
    input: &'a SsiIssuerInput<'a>,
    policy: &'a MdlProfilePolicy<'a>,
    issuer_suites: &[Sign1Suite],
    clock: &impl MdlPolicyClock,
    trust: &impl MdlIssuerTrustProvider,
    status: &impl MdlCredentialStatusProvider,
    constraints: &impl MdlDrivingConstraintPolicy,
) -> Result<MdlProfileReceipt<'a>, ProfileError> {
    if !core::ptr::eq(mdl.document(), input.document()) {
        return Err(ProfileErrorReason::ContextMismatch.into());
    }
    crate::evaluate_profile_rules::check_models(mdl, policy.kind())?;
    let now = clock.now_unix_seconds()?;
    let mut trust_error = None;
    let resolver = |chain: &[Vec<u8>], signed| match trust.validate_issuer(
        chain,
        signed,
        now,
        policy.kind(),
    ) {
        Ok(approved) => match approved.into_parts() {
            Ok(parts) => Some(parts),
            Err(_) => {
                trust_error = Some(ProfileTrustErrorReason::Contract);
                None
            }
        },
        Err(error) => {
            trust_error = Some(error);
            None
        }
    };
    // The suite policy is explicit before verification. Failure never retries
    // another signature or trust operation under a different policy.
    let authentication = authenticate_ssi_issuer_input(input, now, issuer_suites, resolver)
        .map_err(|error| match trust_error {
            Some(reason) => ProfileError::from(reason),
            None => ProfileError::from(error),
        })?;
    let claims = AuthenticatedMdlClaims {
        mdl,
        authentication,
    };
    crate::evaluate_profile_rules::check_issuer_and_dates(&claims, policy, clock, now)?;
    let evidence = status.credential_status(&claims, now)?;
    let assurance = crate::evaluate_profile_rules::check_status(&claims, policy, &evidence, now)?;
    let age = match policy.purpose() {
        ProfilePurpose::Identification => false,
        ProfilePurpose::AgeAtLeast { threshold } => {
            crate::evaluate_profile_rules::check_age(&claims, *threshold)?;
            true
        }
        ProfilePurpose::Driving {
            criterion,
            category_dates,
        } => {
            crate::evaluate_driving_policy::check_driving(
                &claims,
                policy.kind(),
                criterion,
                *category_dates,
                clock,
                now,
                constraints,
            )?;
            false
        }
    };
    Ok(MdlProfileReceipt {
        claims,
        policy,
        evaluated_at: now,
        status: assurance,
        status_evidence: evidence,
        age,
    })
}
impl core::fmt::Debug for AuthenticatedMdlClaims<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthenticatedMdlClaims(REDACTED)")
    }
}
impl core::fmt::Debug for MdlProfileReceipt<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlProfileReceipt(REDACTED)")
    }
}
