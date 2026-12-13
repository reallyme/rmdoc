// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit class applicability, transaction context and fail-closed defaults.
#[path = "support/create_profile.rs"]
mod fixture;
#[path = "support/create_driving.rs"]
mod rules;
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use core::cell::Cell;
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_mdl::{
    CategoryDatePolicy, ConstraintAssessment, DomesticDrivingPrivilege, DrivingCriterion,
    DrivingEvaluationContext, DrivingPrivilege, EuVehicleCategory, EuropeanAcceptanceBasis,
    EuropeanAttestationKind, IssuerAuthorization, MdlCalendarDate, MdlDocument,
    MdlDrivingConstraintPolicy, MdlIssuerSubject, MdlPolicyClock, NoDrivingConstraintRules,
    PrivilegeCode, ProfileError, ProfileErrorReason, ProfileKind, ProfilePurpose,
    verify_mdl_profile,
};
const UNTIL: &str = "2023-11-15T00:13:20Z";
struct Decision(ConstraintAssessment);
impl MdlDrivingConstraintPolicy for Decision {
    fn assess_iso_entitlement(
        &self,
        _: &DrivingEvaluationContext<'_>,
        _: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.0
    }
    fn assess_domestic_entitlement(
        &self,
        _: &DrivingEvaluationContext<'_>,
        _: &DomesticDrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.0
    }
    fn assess_eu_entitlement(
        &self,
        _: &DrivingEvaluationContext<'_>,
        _: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.0
    }
}
#[test]
fn all_category_representations_require_explicit_applicability_even_without_codes()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let generic = [ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
    ])];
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
    let domestic = [ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("domestic_vehicle_class"),
        ValueRef::Map(&class),
    )])];
    for (kind, namespace, name, value, criterion) in [
        (
            ProfileKind::Iso2021,
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "driving_privileges",
            ValueRef::Array(&generic),
            DrivingCriterion::Iso { category_code: "B" },
        ),
        (
            ProfileKind::Aamva1_6,
            mdoc_mdl::AAMVA_NAMESPACE,
            "domestic_driving_privileges",
            ValueRef::Array(&domestic),
            DrivingCriterion::Domestic { class_code: "D" },
        ),
        (
            ProfileKind::European2026,
            mdoc_mdl::EU_MDL_NAMESPACE,
            "driving_privileges_eu",
            ValueRef::Array(&generic),
            DrivingCriterion::European {
                category: EuVehicleCategory::B,
            },
        ),
    ] {
        let bytes = fixture::signed_response(
            &[
                (
                    mdoc_mdl::ISO_MDL_NAMESPACE,
                    "expiry_date",
                    ValueRef::Tag(1004, &expiry),
                ),
                (namespace, name, value),
            ],
            UNTIL,
            false,
        )?;
        let policy = fixture::policy(
            kind,
            ProfilePurpose::Driving {
                criterion,
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
        );
        let trust = if kind == ProfileKind::European2026 {
            fixture::Trust {
                country: "MT",
                jurisdiction: None,
                authorization: IssuerAuthorization::European {
                    attestation: EuropeanAttestationKind::Qualified,
                    acceptance: EuropeanAcceptanceBasis::NationalAcceptance,
                },
                ..Default::default()
            }
        } else {
            fixture::Trust::default()
        };
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &trust,
                &fixture::Status::Good,
                &NoDrivingConstraintRules
            )),
            Some(ProfileErrorReason::EntitlementUnassessed)
        );
        for (decision, expected) in [
            (ConstraintAssessment::Satisfied, None),
            (
                ConstraintAssessment::Denied,
                Some(ProfileErrorReason::EntitlementDenied),
            ),
            (
                ConstraintAssessment::Unassessed,
                Some(ProfileErrorReason::EntitlementUnassessed),
            ),
        ] {
            assert_eq!(
                fixture::reason(fixture::assess(
                    bytes.as_bytes(),
                    &policy,
                    &trust,
                    &fixture::Status::Good,
                    &Decision(decision)
                )),
                expected
            );
        }
        fixture::assess(
            bytes.as_bytes(),
            &policy,
            &trust,
            &fixture::Status::Good,
            &rules::KnownClassRules,
        )?;
    }
    Ok(())
}
struct CodeOnly(Cell<u32>);
impl MdlDrivingConstraintPolicy for CodeOnly {
    fn assess_iso_code(
        &self,
        _: &DrivingEvaluationContext<'_>,
        _: &DrivingPrivilege<'_>,
        _: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        bump(&self.0);
        ConstraintAssessment::Satisfied
    }
}
#[test]
fn code_approval_cannot_substitute_for_unreviewed_category_meaning()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    for category in ["B", "unreviewed-category"] {
        let codes = [ValueRef::Map(&[MapEntry::new(
            ValueRef::Text("code"),
            ValueRef::Text("01"),
        )])];
        let entries = [ValueRef::Map(&[
            MapEntry::new(
                ValueRef::Text("vehicle_category_code"),
                ValueRef::Text(category),
            ),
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
                    mdoc_mdl::ISO_MDL_NAMESPACE,
                    "driving_privileges",
                    ValueRef::Array(&entries),
                ),
            ],
            UNTIL,
            false,
        )?;
        let policy = fixture::policy(
            ProfileKind::Iso2021,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::Iso {
                    category_code: category,
                },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
        );
        let code_only = CodeOnly(Cell::new(0));
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &fixture::Trust::default(),
                &fixture::Status::Good,
                &code_only
            )),
            Some(ProfileErrorReason::EntitlementUnassessed)
        );
        assert_eq!(code_only.0.get(), 0);
        if category != "B" {
            assert_eq!(
                fixture::reason(fixture::assess(
                    bytes.as_bytes(),
                    &policy,
                    &fixture::Trust::default(),
                    &fixture::Status::Good,
                    &rules::KnownClassRules
                )),
                Some(ProfileErrorReason::EntitlementUnassessed)
            );
        }
    }
    Ok(())
}
struct Clock {
    now_calls: Cell<u32>,
    calendar_calls: Cell<u32>,
}
impl MdlPolicyClock for Clock {
    fn now_unix_seconds(&self) -> Result<u64, ProfileError> {
        bump(&self.now_calls);
        Ok(fixture::NOW)
    }
    fn issuer_calendar_date(
        &self,
        _: &MdlIssuerSubject,
        _: u64,
    ) -> Result<MdlCalendarDate, ProfileError> {
        bump(&self.calendar_calls);
        MdlCalendarDate::new("2023-11-15")
    }
}
struct ContextRules<'a> {
    criterion: &'a DrivingCriterion<'a>,
    mdl: &'a MdlDocument<'a>,
    entitlements: Cell<u32>,
    conditions: Cell<u32>,
}
impl ContextRules<'_> {
    fn check(&self, context: &DrivingEvaluationContext<'_>) {
        assert!(core::ptr::eq(context.criterion(), self.criterion));
        assert!(core::ptr::eq(context.claims().mdl(), self.mdl));
        assert_eq!(context.profile(), ProfileKind::Iso2021);
        assert_eq!(context.evaluated_at(), fixture::NOW);
        assert_eq!(context.issuer_calendar_day().as_str(), Ok("2023-11-15"));
        assert_eq!(
            context.claims().authenticated_mso().doc_type,
            mdoc_mdl::MDL_DOCUMENT_TYPE
        );
        assert_eq!(format!("{context:?}"), "DrivingEvaluationContext(REDACTED)");
    }
}
impl MdlDrivingConstraintPolicy for ContextRules<'_> {
    fn assess_iso_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.check(context);
        assert_eq!(entry.vehicle_category_code().as_str(), "B");
        bump(&self.entitlements);
        ConstraintAssessment::Satisfied
    }
    fn assess_iso_code(
        &self,
        context: &DrivingEvaluationContext<'_>,
        _: &DrivingPrivilege<'_>,
        _: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        self.check(context);
        bump(&self.conditions);
        ConstraintAssessment::Satisfied
    }
}
#[test]
fn callbacks_retain_actual_criterion_claims_and_one_issuer_calendar_snapshot()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let day = ValueRef::Text("2023-11-15");
    let old = ValueRef::Text("2023-11-14");
    let codes = [
        ValueRef::Map(&[MapEntry::new(ValueRef::Text("code"), ValueRef::Text("01"))]),
        ValueRef::Map(&[MapEntry::new(ValueRef::Text("code"), ValueRef::Text("02"))]),
    ];
    let entries = [
        ValueRef::Map(&[
            MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
            MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &old)),
        ]),
        ValueRef::Map(&[
            MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
            MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &day)),
            MapEntry::new(ValueRef::Text("codes"), ValueRef::Array(&codes)),
        ]),
    ];
    let bytes = fixture::signed_response(
        &[
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            ),
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "driving_privileges",
                ValueRef::Array(&entries),
            ),
        ],
        UNTIL,
        false,
    )?;
    let root =
        UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(support::TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let input = mdoc_verifier::prepare_ssi_issuer_input(&doc)?;
    let policy = fixture::policy(
        ProfileKind::Iso2021,
        ProfilePurpose::Driving {
            criterion: DrivingCriterion::Iso { category_code: "B" },
            category_dates: CategoryDatePolicy::RequireCategoryExpiry,
        },
    );
    let ProfilePurpose::Driving { criterion, .. } = policy.purpose() else {
        return Err(support::TestError::Missing);
    };
    let rules = ContextRules {
        criterion,
        mdl: &mdl,
        entitlements: Cell::new(0),
        conditions: Cell::new(0),
    };
    let clock = Clock {
        now_calls: Cell::new(0),
        calendar_calls: Cell::new(0),
    };
    let receipt = verify_mdl_profile(
        &mdl,
        &input,
        &policy,
        &[mdoc_crypto::Sign1Suite::Es256P256],
        &clock,
        &fixture::Trust::default(),
        &fixture::Status::Good,
        &rules,
    )?;
    assert_eq!(receipt.evaluated_at(), fixture::NOW);
    assert_eq!(clock.now_calls.get(), 1);
    assert_eq!(clock.calendar_calls.get(), 2);
    assert_eq!(rules.entitlements.get(), 1);
    assert_eq!(rules.conditions.get(), 2);
    Ok(())
}

fn bump(counter: &Cell<u32>) {
    let next = counter.get().checked_add(1);
    assert!(
        next.is_some(),
        "bounded synthetic callback counter overflow"
    );
    if let Some(next) = next {
        counter.set(next);
    }
}
