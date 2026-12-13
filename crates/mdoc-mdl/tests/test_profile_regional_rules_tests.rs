// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regional conditions must retain the same reviewed entitlement and transaction.
#[path = "support/create_profile.rs"]
mod fixture;
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use core::cell::Cell;
use mdoc_mdl::{
    CategoryDatePolicy, ConstraintAssessment, DomesticDrivingPrivilege, DomesticVehicleCode,
    DrivingCriterion, DrivingEvaluationContext, DrivingPrivilege, EuVehicleCategory,
    EuropeanAcceptanceBasis, EuropeanAttestationKind, IssuerAuthorization,
    MdlDrivingConstraintPolicy, MdlText, PrivilegeCode, ProfileKind, ProfilePurpose,
};
struct RegionalRules {
    entitlement: Cell<bool>,
    restriction: Cell<bool>,
    endorsement: Cell<bool>,
    global: Cell<bool>,
}
impl RegionalRules {
    fn new() -> Self {
        Self {
            entitlement: Cell::new(false),
            restriction: Cell::new(false),
            endorsement: Cell::new(false),
            global: Cell::new(false),
        }
    }
    fn check(context: &DrivingEvaluationContext<'_>) {
        assert_eq!(context.evaluated_at(), fixture::NOW);
        assert_eq!(context.issuer_calendar_day().as_str(), Ok("2023-11-14"));
    }
}
impl MdlDrivingConstraintPolicy for RegionalRules {
    fn assess_domestic_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DomesticDrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        Self::check(context);
        assert_eq!(context.profile(), ProfileKind::Aamva1_6);
        assert!(
            matches!(context.criterion(),DrivingCriterion::Domestic{class_code}if *class_code=="D")
        );
        assert!(entry.vehicle_class().is_some());
        assert!(!self.entitlement.replace(true));
        ConstraintAssessment::Satisfied
    }
    fn assess_domestic_restriction(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DomesticDrivingPrivilege<'_>,
        code: &DomesticVehicleCode<'_>,
    ) -> ConstraintAssessment {
        Self::check(context);
        assert!(self.entitlement.get());
        assert!(
            matches!(context.criterion(),DrivingCriterion::Domestic{class_code}if *class_code=="D")
        );
        if entry.vehicle_class().is_some() {
            assert_eq!(code.code().map(MdlText::as_str), Some("L"));
            assert!(!self.restriction.replace(true));
        } else {
            assert!(code.code().is_none());
            assert_eq!(
                code.description().as_str(),
                "synthetic credential-wide condition"
            );
            assert!(!self.global.replace(true));
        }
        ConstraintAssessment::Satisfied
    }
    fn assess_domestic_endorsement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DomesticDrivingPrivilege<'_>,
        code: &DomesticVehicleCode<'_>,
    ) -> ConstraintAssessment {
        Self::check(context);
        assert!(self.entitlement.get());
        assert!(entry.vehicle_class().is_some());
        assert_eq!(code.code().map(MdlText::as_str), Some("H"));
        assert!(!self.endorsement.replace(true));
        ConstraintAssessment::Satisfied
    }
    fn assess_eu_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        Self::check(context);
        assert_eq!(context.profile(), ProfileKind::European2026);
        assert!(
            matches!(context.criterion(),DrivingCriterion::European{category}if *category==EuVehicleCategory::B)
        );
        assert_eq!(entry.vehicle_category_code().as_str(), "B");
        assert!(!self.entitlement.replace(true));
        ConstraintAssessment::Satisfied
    }
    fn assess_eu_code(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
        code: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        Self::check(context);
        assert!(self.entitlement.get());
        assert_eq!(entry.vehicle_category_code().as_str(), "B");
        assert_eq!(code.code().as_str(), "61");
        assert!(!self.restriction.replace(true));
        ConstraintAssessment::Satisfied
    }
    fn assess_administrative_information(
        &self,
        context: &DrivingEvaluationContext<'_>,
        text: &MdlText<'_>,
    ) -> ConstraintAssessment {
        Self::check(context);
        assert!(self.entitlement.get());
        assert_eq!(text.as_str(), "synthetic administrative review");
        assert!(!self.global.replace(true));
        ConstraintAssessment::Satisfied
    }
}
#[test]
fn domestic_restriction_endorsement_and_classless_conditions_keep_actual_request_context()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let class = [
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_class_code"),
            ValueRef::Text("D"),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_class_description"),
            ValueRef::Text("synthetic light vehicle class"),
        ),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
    ];
    let restrictions = [ValueRef::Map(&[
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_restriction_code"),
            ValueRef::Text("L"),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_restriction_description"),
            ValueRef::Text("synthetic restriction"),
        ),
    ])];
    let endorsements = [ValueRef::Map(&[
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_endorsement_code"),
            ValueRef::Text("H"),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_endorsement_description"),
            ValueRef::Text("synthetic endorsement"),
        ),
    ])];
    let global = [ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("domestic_vehicle_restriction_description"),
        ValueRef::Text("synthetic credential-wide condition"),
    )])];
    let entries = [
        ValueRef::Map(&[
            MapEntry::new(
                ValueRef::Text("domestic_vehicle_class"),
                ValueRef::Map(&class),
            ),
            MapEntry::new(
                ValueRef::Text("domestic_vehicle_restrictions"),
                ValueRef::Array(&restrictions),
            ),
            MapEntry::new(
                ValueRef::Text("domestic_vehicle_endorsements"),
                ValueRef::Array(&endorsements),
            ),
        ]),
        ValueRef::Map(&[MapEntry::new(
            ValueRef::Text("domestic_vehicle_restrictions"),
            ValueRef::Array(&global),
        )]),
    ];
    let bytes = fixture::signed_response(
        &[
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            ),
            (
                mdoc_mdl::AAMVA_NAMESPACE,
                "domestic_driving_privileges",
                ValueRef::Array(&entries),
            ),
        ],
        "2023-11-15T00:13:20Z",
        false,
    )?;
    let policy = fixture::policy(
        ProfileKind::Aamva1_6,
        ProfilePurpose::Driving {
            criterion: DrivingCriterion::Domestic { class_code: "D" },
            category_dates: CategoryDatePolicy::RequireCategoryExpiry,
        },
    );
    let rules = RegionalRules::new();
    fixture::assess(
        bytes.as_bytes(),
        &policy,
        &fixture::Trust::default(),
        &fixture::Status::Good,
        &rules,
    )?;
    assert!(
        rules.entitlement.get()
            && rules.restriction.get()
            && rules.endorsement.get()
            && rules.global.get()
    );
    Ok(())
}
#[test]
fn eu_category_conditions_and_admin_review_share_authenticated_evaluation_context()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let codes = [ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("code"),
        ValueRef::Text("61"),
    )])];
    let entries = [ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
        MapEntry::new(ValueRef::Text("codes"), ValueRef::Array(&codes)),
    ])];
    let bytes = fixture::signed_response(
        &[
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            ),
            (
                mdoc_mdl::EU_MDL_NAMESPACE,
                "driving_privileges_eu",
                ValueRef::Array(&entries),
            ),
            (
                mdoc_mdl::EU_MDL_NAMESPACE,
                "administrative_information",
                ValueRef::Text("synthetic administrative review"),
            ),
        ],
        "2023-11-15T00:13:20Z",
        false,
    )?;
    let policy = fixture::policy(
        ProfileKind::European2026,
        ProfilePurpose::Driving {
            criterion: DrivingCriterion::European {
                category: EuVehicleCategory::B,
            },
            category_dates: CategoryDatePolicy::RequireCategoryExpiry,
        },
    );
    let trust = fixture::Trust {
        country: "MT",
        jurisdiction: None,
        authorization: IssuerAuthorization::European {
            attestation: EuropeanAttestationKind::PublicSectorAuthenticSource,
            acceptance: EuropeanAcceptanceBasis::NationalAcceptance,
        },
        ..Default::default()
    };
    let rules = RegionalRules::new();
    fixture::assess(
        bytes.as_bytes(),
        &policy,
        &trust,
        &fixture::Status::Good,
        &rules,
    )?;
    assert!(rules.entitlement.get() && rules.restriction.get() && rules.global.get());
    assert!(!rules.endorsement.get());
    Ok(())
}
