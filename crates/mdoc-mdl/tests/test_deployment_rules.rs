// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact credential, jurisdiction, privilege and transaction rule bindings.

#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "support/create_deployment.rs"]
mod deployment;
#[path = "support/create_profile.rs"]
mod fixture;
mod support;

use codec_cbor::general::{MapEntry, ValueRef};
use deployment::{NOW, TRANSACTION, TestError, Transport, credential, snapshot};
use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider};
use mdoc_mdl::{
    CategoryDatePolicy, DrivingCriterion, ProfileErrorReason, ProfileKind, ProfilePurpose,
};
use rmdoc_proto::v1::{
    DeploymentConstraintAssessment as Assessment, DeploymentDrivingDecision,
    DeploymentDrivingRuleKind as Kind, DeploymentProfile as Profile,
};

fn hash(bytes: &[u8]) -> Result<Vec<u8>, TestError> {
    Ok(ReallyMeCrypto
        .digest(DigestAlgorithm::Sha256, bytes)?
        .as_bytes()
        .to_vec())
}
#[test]
fn every_rule_is_bound_to_actual_credential_privilege_condition_jurisdiction_and_transaction()
-> Result<(), TestError> {
    let date = ValueRef::Text("2030-01-01");
    let condition = support::encoded(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("code"),
        ValueRef::Text("01"),
    )]))?;
    let condition_frame = deployment::frame(condition.as_bytes())?;
    let entry = support::encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &date)),
        MapEntry::new(
            ValueRef::Text("codes"),
            ValueRef::Array(&[ValueRef::Received(&condition_frame)]),
        ),
    ]))?;
    let entry_frame = deployment::frame(entry.as_bytes())?;
    let privileges = [ValueRef::Received(&entry_frame)];
    let bytes = credential(&[(
        mdoc_mdl::ISO_MDL_NAMESPACE,
        "driving_privileges",
        ValueRef::Array(&privileges),
    )])?;
    let mut original = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    let base = DeploymentDrivingDecision {
        transaction_id: TRANSACTION.to_vec().into(),
        disclosed_document_sha256: {
            let response = mdoc_core::UnverifiedDeviceResponse::parse::<65536>(
                bytes.as_bytes(),
                mdoc_core::IsoEncodingProfile::Iso2021,
            )?;
            hash(
                response
                    .document_at(0)?
                    .ok_or(TestError::Missing)?
                    .as_encoded(),
            )?
            .into()
        },
        issuer_certificate_sha256: hash(deployment::LEAF)?.into(),
        iaca_certificate_sha256: hash(deployment::ROOT)?.into(),
        issuer_auth_payload_sha256: deployment::fingerprint(bytes.as_bytes())?.into(),
        jurisdiction: "US-UT".to_owned().into(),
        profile: Profile::Iso2021.into(),
        kind: Kind::IsoEntitlement.into(),
        privilege_sha256: hash(entry.as_bytes())?.into(),
        assessment: Assessment::Satisfied.into(),
        observed_at: NOW,
        valid_until: NOW + 60,
        condition_sha256: Default::default(),
    };
    original.driving_decisions.push(base.clone());
    let mut conditional = base.clone();
    conditional.kind = Kind::IsoCode.into();
    conditional.condition_sha256 = hash(condition.as_bytes())?.into();
    original.driving_decisions.push(conditional);
    for case in 0..15 {
        let mut policy = original.clone();
        let expected = match case {
            0 => None,
            1 => {
                policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .assessment = Assessment::Denied.into();
                Some(ProfileErrorReason::EntitlementDenied)
            }
            2 => {
                policy
                    .driving_decisions
                    .get_mut(1)
                    .ok_or(TestError::Missing)?
                    .assessment = Assessment::Denied.into();
                Some(ProfileErrorReason::ConstraintDenied)
            }
            3 => {
                policy
                    .driving_decisions
                    .get_mut(1)
                    .ok_or(TestError::Missing)?
                    .assessment = Assessment::Unassessed.into();
                Some(ProfileErrorReason::ConstraintsUnassessed)
            }
            4 => {
                policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .transaction_id = vec![9; 32].into();
                Some(ProfileErrorReason::EntitlementUnassessed)
            }
            5 => {
                policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .issuer_auth_payload_sha256 = vec![9; 32].into();
                Some(ProfileErrorReason::EntitlementUnassessed)
            }
            6 => {
                policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .jurisdiction = "US-NY".to_owned().into();
                Some(ProfileErrorReason::EntitlementUnassessed)
            }
            7 => {
                policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .profile = Profile::Aamva16.into();
                Some(ProfileErrorReason::EntitlementUnassessed)
            }
            8 => {
                policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .privilege_sha256 = vec![9; 32].into();
                Some(ProfileErrorReason::EntitlementUnassessed)
            }
            9 => {
                policy
                    .driving_decisions
                    .get_mut(1)
                    .ok_or(TestError::Missing)?
                    .condition_sha256 = vec![9; 32].into();
                Some(ProfileErrorReason::ConstraintsUnassessed)
            }
            10 => {
                policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .valid_until = NOW;
                policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .observed_at = NOW - 1;
                Some(ProfileErrorReason::EntitlementUnassessed)
            }
            11 => {
                policy
                    .driving_decisions
                    .get_mut(1)
                    .ok_or(TestError::Missing)?
                    .observed_at = NOW + 1;
                Some(ProfileErrorReason::ConstraintsUnassessed)
            }
            _ => {
                let row = policy
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?;
                match case {
                    12 => row.disclosed_document_sha256 = vec![9; 32].into(),
                    13 => row.issuer_certificate_sha256 = vec![9; 32].into(),
                    _ => row.iaca_certificate_sha256 = vec![9; 32].into(),
                }
                Some(ProfileErrorReason::EntitlementUnassessed)
            }
        };
        let result = deployment::assess(
            bytes.as_bytes(),
            policy,
            ProfileKind::Iso2021,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::Iso { category_code: "B" },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
            &Transport::default(),
        )?;
        assert_eq!(result.err(), expected, "case {case}");
    }
    for case in 0..8 {
        let mut base = original.clone();
        if case != 5 {
            base.driving_decisions.clear();
        }
        if case != 7 {
            base.jurisdiction_source_id = vec![7; 32].into();
        }
        let mut observation = original.clone();
        observation.source_id = vec![if case == 1 { 8 } else { 7 }; 32].into();
        observation.snapshot_id = vec![8; 32].into();
        match case {
            2 => {
                observation
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .disclosed_document_sha256 = vec![9; 32].into()
            }
            3 => {
                observation
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .issuer_certificate_sha256 = vec![9; 32].into()
            }
            4 => {
                let row = observation
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?;
                row.assessment = Assessment::Denied.into();
                row.observed_at = NOW + 1;
            }
            5 => {
                observation
                    .driving_decisions
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .assessment = Assessment::Denied.into()
            }
            6 => {
                observation.observed_at = NOW - 1;
                observation.valid_until = NOW;
            }
            _ => {}
        }
        let source = RuleSource {
            message: observation,
            calls: std::cell::Cell::new(0),
        };
        let result = deployment::assess(
            bytes.as_bytes(),
            base,
            ProfileKind::Iso2021,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::Iso { category_code: "B" },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
            &source,
        )?;
        if case == 0 {
            assert!(result.is_ok());
        } else {
            assert_eq!(
                result,
                Err(ProfileErrorReason::EntitlementUnassessed),
                "runtime case {case}"
            );
        }
        assert_eq!(
            source.calls.get(),
            u32::from(case != 7),
            "one observation serves entitlement and code evaluations"
        );
    }
    for case in 0..4 {
        let mut base = original.clone();
        for index in 0..base.driving_decisions.len() {
            base.driving_decisions
                .get_mut(index)
                .ok_or(TestError::Missing)?
                .observed_at = NOW - 2;
        }
        base.jurisdiction_source_id = vec![7; 32].into();
        let mut observation = original.clone();
        observation.source_id = vec![7; 32].into();
        observation.snapshot_id = vec![8; 32].into();
        let newest = observation
            .driving_decisions
            .get_mut(0)
            .ok_or(TestError::Missing)?;
        newest.assessment = Assessment::Denied.into();
        match case {
            0 => {
                newest.observed_at = NOW - 1;
                newest.valid_until = NOW;
            }
            1 => newest.observed_at = NOW + 1,
            2 => newest.assessment = Assessment::Unassessed.into(),
            _ => {
                newest.observed_at = NOW - 2;
                newest.valid_until = NOW;
                newest.assessment = Assessment::Satisfied.into();
            }
        }
        let source = RuleSource {
            message: observation,
            calls: std::cell::Cell::new(0),
        };
        assert_eq!(
            deployment::assess(
                bytes.as_bytes(),
                base,
                ProfileKind::Iso2021,
                ProfilePurpose::Driving {
                    criterion: DrivingCriterion::Iso { category_code: "B" },
                    category_dates: CategoryDatePolicy::RequireCategoryExpiry
                },
                &source
            )?,
            Err(ProfileErrorReason::EntitlementUnassessed),
            "newer observation case {case}"
        );
    }
    Ok(())
}

struct RuleSource {
    message: rmdoc_proto::v1::DeploymentTrustSnapshot,
    calls: std::cell::Cell<u32>,
}
impl mdoc_mdl::DeploymentStatusTransport for RuleSource {
    fn observe_administration(
        &self,
        _: &mdoc_mdl::AuthenticatedMdlClaims<'_>,
        _: u64,
    ) -> Result<Option<mdoc_mdl::TrustedDeploymentSnapshot>, mdoc_mdl::DeploymentError> {
        Err(mdoc_mdl::DeploymentErrorReason::Context.into())
    }
    fn observe_jurisdiction(
        &self,
        context: &mdoc_mdl::DrivingEvaluationContext<'_>,
    ) -> Result<Option<mdoc_mdl::TrustedDeploymentSnapshot>, mdoc_mdl::DeploymentError> {
        assert_eq!(context.evaluated_at(), NOW);
        self.calls.set(self.calls.get() + 1);
        let mut id = [0; 32];
        id.copy_from_slice(self.message.source_id.as_ref());
        mdoc_mdl::TrustedDeploymentSnapshot::from_trusted_source(
            self.message.clone(),
            ssi_trust::TrustSourceEvidence {
                source_id: id,
                snapshot_id: [8; 32],
            },
        )
        .map(Some)
    }
    fn retrieve(
        &self,
        _: &rmdoc_proto::v1::DeploymentStatusEndpoint,
        _: u64,
    ) -> Result<mdoc_mdl::DeploymentStatusCwt, mdoc_mdl::DeploymentError> {
        Err(mdoc_mdl::DeploymentErrorReason::Unavailable.into())
    }
}

#[test]
fn absence_of_a_dictionary_or_a_decision_never_grants_an_uncoded_entitlement()
-> Result<(), TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let row = [
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
    ];
    let privileges = [ValueRef::Map(&row)];
    let bytes = credential(&[(
        mdoc_mdl::ISO_MDL_NAMESPACE,
        "driving_privileges",
        ValueRef::Array(&privileges),
    )])?;
    let policy = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    assert_eq!(
        deployment::assess(
            bytes.as_bytes(),
            policy,
            ProfileKind::Iso2021,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::Iso { category_code: "B" },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry
            },
            &Transport::default()
        )?,
        Err(ProfileErrorReason::EntitlementUnassessed)
    );
    Ok(())
}

fn decision_for(
    bytes: &[u8],
    profile: Profile,
    jurisdiction: &str,
    privilege: &[u8],
) -> Result<DeploymentDrivingDecision, TestError> {
    let response = mdoc_core::UnverifiedDeviceResponse::parse::<65536>(
        bytes,
        mdoc_core::IsoEncodingProfile::Iso2021,
    )?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let mut row = DeploymentDrivingDecision::default();
    row.transaction_id = TRANSACTION.to_vec().into();
    row.disclosed_document_sha256 = hash(document.as_encoded())?.into();
    row.issuer_auth_payload_sha256 = deployment::fingerprint(bytes)?.into();
    row.jurisdiction = jurisdiction.to_owned().into();
    row.profile = profile.into();
    row.privilege_sha256 = hash(privilege)?.into();
    row.assessment = Assessment::Satisfied.into();
    row.observed_at = NOW;
    row.valid_until = NOW + 60;
    row.issuer_certificate_sha256 = hash(deployment::LEAF)?.into();
    row.iaca_certificate_sha256 = hash(deployment::ROOT)?.into();
    Ok(row)
}
#[test]
fn domestic_entitlement_restriction_and_endorsement_require_distinct_authoritative_decisions()
-> Result<(), TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let class = [
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_class_code"),
            ValueRef::Text("D"),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_class_description"),
            ValueRef::Text("synthetic class"),
        ),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
    ];
    let restriction = support::encoded(&ValueRef::Map(&[
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_restriction_code"),
            ValueRef::Text("L"),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_restriction_description"),
            ValueRef::Text("synthetic restriction"),
        ),
    ]))?;
    let endorsement = support::encoded(&ValueRef::Map(&[
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_endorsement_code"),
            ValueRef::Text("H"),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_endorsement_description"),
            ValueRef::Text("synthetic endorsement"),
        ),
    ]))?;
    let restriction_frame = deployment::frame(restriction.as_bytes())?;
    let endorsement_frame = deployment::frame(endorsement.as_bytes())?;
    let entry = support::encoded(&ValueRef::Map(&[
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_class"),
            ValueRef::Map(&class),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_restrictions"),
            ValueRef::Array(&[ValueRef::Received(&restriction_frame)]),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_endorsements"),
            ValueRef::Array(&[ValueRef::Received(&endorsement_frame)]),
        ),
    ]))?;
    let frame = deployment::frame(entry.as_bytes())?;
    let bytes = credential(&[(
        mdoc_mdl::AAMVA_NAMESPACE,
        "domestic_driving_privileges",
        ValueRef::Array(&[ValueRef::Received(&frame)]),
    )])?;
    let mut base = snapshot(bytes.as_bytes(), Profile::Aamva16)?;
    let mut row = decision_for(
        bytes.as_bytes(),
        Profile::Aamva16,
        "US-UT",
        entry.as_bytes(),
    )?;
    row.kind = Kind::DomesticEntitlement.into();
    base.driving_decisions.push(row.clone());
    row.kind = Kind::DomesticRestriction.into();
    row.condition_sha256 = hash(restriction.as_bytes())?.into();
    base.driving_decisions.push(row.clone());
    row.kind = Kind::DomesticEndorsement.into();
    row.condition_sha256 = hash(endorsement.as_bytes())?.into();
    base.driving_decisions.push(row);
    for denied in 0..4 {
        let mut message = base.clone();
        if denied > 0 {
            message
                .driving_decisions
                .get_mut(denied - 1)
                .ok_or(TestError::Missing)?
                .assessment = Assessment::Denied.into();
        }
        let result = deployment::assess(
            bytes.as_bytes(),
            message,
            ProfileKind::Aamva1_6,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::Domestic { class_code: "D" },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
            &Transport::default(),
        )?;
        assert_eq!(
            result.err(),
            match denied {
                0 => None,
                1 => Some(ProfileErrorReason::EntitlementDenied),
                _ => Some(ProfileErrorReason::ConstraintDenied),
            }
        );
    }
    Ok(())
}
#[test]
fn european_entitlement_code_and_administrative_text_use_the_actual_selected_authority()
-> Result<(), TestError> {
    use rmdoc_proto::v1::{
        DeploymentEuropeanAttestation as Attestation, DeploymentEuropeanRecognition as Recognition,
    };
    let expiry = ValueRef::Text("2030-01-01");
    let condition = support::encoded(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("code"),
        ValueRef::Text("61"),
    )]))?;
    let condition_frame = deployment::frame(condition.as_bytes())?;
    let entry = support::encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
        MapEntry::new(
            ValueRef::Text("codes"),
            ValueRef::Array(&[ValueRef::Received(&condition_frame)]),
        ),
    ]))?;
    let frame = deployment::frame(entry.as_bytes())?;
    let leaf = include_bytes!("../../../vectors/issuer-trust/mt-leaf-p256.der");
    let root = include_bytes!("../../../vectors/issuer-trust/mt-root.der");
    let text = "synthetic administrative review";
    let bytes = deployment::credential_with_certificate(
        &[
            (
                mdoc_mdl::EU_MDL_NAMESPACE,
                "driving_privileges_eu",
                ValueRef::Array(&[ValueRef::Received(&frame)]),
            ),
            (
                mdoc_mdl::EU_MDL_NAMESPACE,
                "administrative_information",
                ValueRef::Text(text),
            ),
        ],
        leaf,
        mdoc_crypto::Sign1Suite::Es256P256,
    )?;
    let mut base = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    let authority = base.issuers.get_mut(0).ok_or(TestError::Missing)?;
    authority.profile = Profile::European2026.into();
    authority.country = "MT".to_owned().into();
    authority.jurisdiction = "MT-60".to_owned().into();
    authority.european_attestation = Attestation::PublicSectorAuthenticSource.into();
    authority.european_recognition = Recognition::NationalAcceptance.into();
    authority.iaca_certificate_der = root.to_vec().into();
    let administrative = base
        .administrative_status
        .get_mut(0)
        .ok_or(TestError::Missing)?;
    administrative.issuer_certificate_sha256 = hash(leaf)?.into();
    administrative.iaca_certificate_sha256 = hash(root)?.into();
    let mut row = decision_for(
        bytes.as_bytes(),
        Profile::European2026,
        "MT-60",
        entry.as_bytes(),
    )?;
    row.issuer_certificate_sha256 = hash(leaf)?.into();
    row.iaca_certificate_sha256 = hash(root)?.into();
    row.kind = Kind::EuropeanEntitlement.into();
    base.driving_decisions.push(row.clone());
    row.kind = Kind::EuropeanCode.into();
    row.condition_sha256 = hash(condition.as_bytes())?.into();
    base.driving_decisions.push(row.clone());
    row.kind = Kind::EuropeanAdministrativeInformation.into();
    row.privilege_sha256 = hash(text.as_bytes())?.into();
    row.condition_sha256.clear();
    base.driving_decisions.push(row);
    for denied in 0..4 {
        let mut message = base.clone();
        if denied > 0 {
            message
                .driving_decisions
                .get_mut(denied - 1)
                .ok_or(TestError::Missing)?
                .assessment = Assessment::Denied.into();
        }
        let result = deployment::assess(
            bytes.as_bytes(),
            message,
            ProfileKind::European2026,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::European {
                    category: mdoc_mdl::EuVehicleCategory::B,
                },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
            &Transport::default(),
        )?;
        assert_eq!(
            result.err(),
            match denied {
                0 => None,
                1 => Some(ProfileErrorReason::EntitlementDenied),
                _ => Some(ProfileErrorReason::ConstraintDenied),
            }
        );
    }
    Ok(())
}
