// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_mdl::{
    ApprovedMdlIssuer, AuthenticatedMdlClaims, CategoryDatePolicy, ConstraintAssessment,
    CredentialFreshnessPolicy, CredentialStatusEvidence, DomesticDrivingPrivilege,
    DrivingCriterion, DrivingEvaluationContext, DrivingPrivilege, EuVehicleCategory,
    EuropeanAcceptanceBasis, EuropeanAttestationKind, EvidenceWindow, FederalAcceptanceBasis,
    IssuerAuthorization, MdlCredentialStatusProvider, MdlDocument, MdlDrivingConstraintPolicy,
    MdlIssuerSubject, MdlIssuerTrustProvider, MdlProfilePolicy, ProfileErrorReason, ProfileKind,
    ProfilePurpose, ProfileTrustErrorReason, UtcMdlPolicyClock, verify_mdl_profile,
};
const NOW: u64 = 1_700_000_001;
struct Provider {
    kind: ProfileKind,
    controls: u8,
}
impl MdlIssuerTrustProvider for Provider {
    fn validate_issuer(
        &self,
        _chain: &[Vec<u8>],
        _signed: u64,
        _now: u64,
        _profile: ProfileKind,
    ) -> Result<ApprovedMdlIssuer, ProfileTrustErrorReason> {
        if self.controls & 1 != 0 {
            return Err(ProfileTrustErrorReason::Untrusted);
        }
        let eu = self.kind == ProfileKind::European2026;
        let subject = MdlIssuerSubject::new(
            if eu { "MT" } else { "US" },
            None,
            if eu { None } else { Some("US-CA") },
        )
        .map_err(|_| ProfileTrustErrorReason::Contract)?;
        let authorization = match self.kind {
            ProfileKind::European2026 => IssuerAuthorization::European {
                attestation: EuropeanAttestationKind::PublicSectorAuthenticSource,
                acceptance: EuropeanAcceptanceBasis::NationalAcceptance,
            },
            ProfileKind::UsRealIdFederalWaiver => IssuerAuthorization::UsRealId {
                basis: if self.controls & 16 == 0 {
                    FederalAcceptanceBasis::TsaWaiver
                } else {
                    FederalAcceptanceBasis::AgencyPolicy
                },
            },
            ProfileKind::UsRealId => IssuerAuthorization::UsRealIdIssuer,
            ProfileKind::Aamva1_6 => IssuerAuthorization::Aamva1_6,
            _ => IssuerAuthorization::IsoDocumentSigner,
        };
        let observed = if self.controls & 2 != 0 {
            NOW - 1000
        } else {
            NOW
        };
        let authority = EvidenceWindow::new(NOW - 2000, observed, NOW + 1000)
            .map_err(|_| ProfileTrustErrorReason::Contract)?;
        // Pinned synthetic fixture key, not an X.509 path-validation oracle.
        let public = mdoc_core::SensitiveBytes::<65>::copy_from_slice(&[
            0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e,
            0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e,
            0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ])
        .map_err(|_| ProfileTrustErrorReason::Contract)?;
        let path = ssi_mdoc::MdocCertificatePathValidation {
            public_key: zeroize::Zeroizing::new(public.as_slice().to_vec()),
            not_before_unix: 1_600_000_000,
            not_after_unix: 1_900_000_000,
            iaca_not_before_unix: 1_600_000_000,
            iaca_not_after_unix: 1_900_000_000,
        };
        ApprovedMdlIssuer::new(path, subject, authorization, authority)
            .map_err(|_| ProfileTrustErrorReason::Contract)
    }
}
struct Status(u8);
impl MdlCredentialStatusProvider for Status {
    fn credential_status(
        &self,
        _claims: &AuthenticatedMdlClaims<'_>,
        _now: u64,
    ) -> Result<CredentialStatusEvidence, ProfileTrustErrorReason> {
        match self.0 % 3 {
            0 => Ok(CredentialStatusEvidence::unknown()),
            1 => Ok(CredentialStatusEvidence::revoked()),
            _ => Ok(CredentialStatusEvidence::good(
                EvidenceWindow::new(NOW - 1, NOW, NOW + 1000)
                    .map_err(|_| ProfileTrustErrorReason::Contract)?,
            )),
        }
    }
}
/// Exercise authenticated issuer policy with four selector bytes and raw response CBOR.
/// Synthetic providers isolate policy and signature mechanics; they are not PKI proof.
/// # Errors
/// Returns fixed ownership, status, policy-contract or unexpected-provider invariants.
pub fn exercise_mdl_policy(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES || input.len() < 4 {
        return Ok(());
    }
    let (selectors, body) = input
        .split_at_checked(4)
        .ok_or(InvariantReason::ByteLimit)?;
    let [kind, purpose, status, controls] = selectors else {
        return Err(InvariantReason::InvalidSchema.into());
    };
    let kind = match kind % 5 {
        0 => ProfileKind::Iso2021,
        1 => ProfileKind::Edition2Draft,
        2 => ProfileKind::Aamva1_6,
        3 if *controls & 64 != 0 => ProfileKind::UsRealIdFederalWaiver,
        3 => ProfileKind::UsRealId,
        _ => ProfileKind::European2026,
    };
    let purpose = match purpose % 4 {
        0 => ProfilePurpose::Identification,
        1 => ProfilePurpose::AgeAtLeast { threshold: 18 },
        2 => ProfilePurpose::Driving {
            criterion: if kind == ProfileKind::European2026 {
                DrivingCriterion::European {
                    category: EuVehicleCategory::B,
                }
            } else {
                DrivingCriterion::Iso { category_code: "B" }
            },
            category_dates: CategoryDatePolicy::RequireCategoryExpiry,
        },
        _ => ProfilePurpose::Driving {
            criterion: DrivingCriterion::Domestic { class_code: "D" },
            category_dates: CategoryDatePolicy::RequireCategoryExpiry,
        },
    };
    let policy = MdlProfilePolicy::new(
        kind,
        purpose,
        60,
        CredentialFreshnessPolicy::ShortLivedMso {
            max_duration_seconds: 7200,
            max_status_age_seconds: 60,
        },
    );
    let encoding = if kind == ProfileKind::Edition2Draft
        || (matches!(
            kind,
            ProfileKind::UsRealId | ProfileKind::UsRealIdFederalWaiver
        ) && *controls & 32 != 0)
    {
        IsoEncodingProfile::Edition2Draft
    } else {
        IsoEncodingProfile::Iso2021
    };
    let Ok(root) = UnverifiedDeviceResponse::parse::<4096>(body, encoding) else {
        return Ok(());
    };
    let Some(doc) = root
        .document_at(0)
        .map_err(|_| InvariantReason::ProviderFailure)?
    else {
        return Ok(());
    };
    let Ok(mdl) = MdlDocument::parse(&doc) else {
        return Ok(());
    };
    let Ok(prepared) = mdoc_verifier::prepare_ssi_issuer_input(&doc) else {
        return Ok(());
    };
    match verify_mdl_profile(
        &mdl,
        &prepared,
        &policy,
        &[mdoc_crypto::Sign1Suite::Es256P256],
        &UtcMdlPolicyClock::new(NOW),
        &Provider {
            kind,
            controls: *controls,
        },
        &Status(*status),
        &Rules(*controls),
    ) {
        Ok(receipt) => {
            crate::exercise_profile_age_binding::check(&receipt, selectors[1], *controls)?;
            if !core::ptr::eq(receipt.claims().mdl(), &mdl)
                || !core::ptr::eq(receipt.policy(), &policy)
                || *status % 3 == 1
                || *controls & 3 != 0
                || (kind == ProfileKind::UsRealIdFederalWaiver && *controls & 48 != 0)
                || (matches!(policy.purpose(), ProfilePurpose::Driving { .. })
                    && *controls & 12 != 0)
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
        Err(error) if matches!(error.reason(), ProfileErrorReason::ProviderContract) => {
            return Err(InvariantReason::ProviderFailure.into());
        }
        Err(_) => {}
    }
    Ok(())
}

// Synthetic dictionary approvals cover only the retained test classes. They do
// not represent national traffic-law rules or a deployable jurisdiction policy.
struct Rules(u8);
impl Rules {
    fn decision(
        &self,
        context: &DrivingEvaluationContext<'_>,
        known: bool,
    ) -> ConstraintAssessment {
        if context.evaluated_at() != NOW || !known {
            return ConstraintAssessment::Unassessed;
        }
        if self.0 & 4 != 0 {
            ConstraintAssessment::Denied
        } else if self.0 & 8 != 0 {
            ConstraintAssessment::Unassessed
        } else {
            ConstraintAssessment::Satisfied
        }
    }
}
impl MdlDrivingConstraintPolicy for Rules {
    fn assess_iso_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.decision(context,matches!(context.criterion(),DrivingCriterion::Iso{category_code}if *category_code=="B" && entry.vehicle_category_code().as_str()==*category_code))
    }
    fn assess_domestic_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DomesticDrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.decision(context,matches!((context.criterion(),entry.vehicle_class()),(DrivingCriterion::Domestic{class_code},Some(class))if *class_code=="D" && class.code().as_str()==*class_code))
    }
    fn assess_eu_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.decision(context,matches!(context.criterion(),DrivingCriterion::European{category}if category.as_str()=="B" && entry.vehicle_category_code().as_str()==category.as_str()))
    }
}
