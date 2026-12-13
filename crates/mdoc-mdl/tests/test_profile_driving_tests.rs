// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed synthetic mDL profile acceptance and rejection regressions.
#[path = "support/create_profile.rs"]
mod fixture;
#[path = "support/create_driving.rs"]
mod rules;
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_mdl::{
    CategoryDatePolicy, ConstraintAssessment, DrivingCriterion, DrivingEvaluationContext,
    DrivingPrivilege, EuVehicleCategory, EuropeanAcceptanceBasis, EuropeanAttestationKind,
    IssuerAuthorization, MdlDrivingConstraintPolicy, PrivilegeCode, ProfileErrorReason,
    ProfileField, ProfileKind, ProfilePurpose,
};
const LONG: &str = "2023-11-15T00:13:20Z";
struct CodeRule;
impl MdlDrivingConstraintPolicy for CodeRule {
    fn assess_iso_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        rules::KnownClassRules.assess_iso_entitlement(context, entry)
    }
    fn assess_eu_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        rules::KnownClassRules.assess_eu_entitlement(context, entry)
    }

    fn assess_iso_code(
        &self,
        _: &DrivingEvaluationContext<'_>,
        _: &DrivingPrivilege<'_>,
        code: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        match code.code().as_str() {
            "01" => ConstraintAssessment::Satisfied,
            "deny" => ConstraintAssessment::Denied,
            _ => ConstraintAssessment::Unassessed,
        }
    }
    fn assess_eu_code(
        &self,
        claims: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
        code: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        self.assess_iso_code(claims, entry, code)
    }
}
#[test]
fn iso_driving_requires_current_unique_category_and_every_condition()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let before = ValueRef::Text("2023-11-13");
    let codes1 = [ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("code"),
        ValueRef::Text("01"),
    )])];
    let codes2 = [
        ValueRef::Map(&[MapEntry::new(ValueRef::Text("code"), ValueRef::Text("01"))]),
        ValueRef::Map(&[MapEntry::new(
            ValueRef::Text("code"),
            ValueRef::Text("unknown"),
        )]),
    ];
    let denied = [ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("code"),
        ValueRef::Text("deny"),
    )])];
    let policy = fixture::policy(
        ProfileKind::Iso2021,
        ProfilePurpose::Driving {
            criterion: DrivingCriterion::Iso { category_code: "B" },
            category_dates: CategoryDatePolicy::RequireCategoryExpiry,
        },
    );
    for (codes, expected) in [
        (None, None),
        (Some(codes1.as_slice()), None),
        (
            Some(codes2.as_slice()),
            Some(ProfileErrorReason::ConstraintsUnassessed),
        ),
        (
            Some(denied.as_slice()),
            Some(ProfileErrorReason::ConstraintDenied),
        ),
    ] {
        let mut fields = vec![
            MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
            MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
        ];
        if let Some(codes) = codes {
            fields.push(MapEntry::new(
                ValueRef::Text("codes"),
                ValueRef::Array(codes),
            ));
        }
        let entries = [ValueRef::Map(&fields)];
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
            LONG,
            false,
        )?;
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &fixture::Trust::default(),
                &fixture::Status::Good,
                &CodeRule
            )),
            expected
        );
        if codes.is_some() {
            assert_eq!(
                fixture::reason(fixture::assess(
                    bytes.as_bytes(),
                    &policy,
                    &fixture::Trust::default(),
                    &fixture::Status::Good,
                    &rules::KnownClassRules
                )),
                Some(ProfileErrorReason::ConstraintsUnassessed)
            );
        }
    }
    let active = [
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
    ];
    let expired = [
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &before)),
    ];
    for (entries, expected) in [
        (vec![ValueRef::Map(&active)], None),
        (vec![ValueRef::Map(&expired), ValueRef::Map(&active)], None),
        (
            vec![ValueRef::Map(&active), ValueRef::Map(&active)],
            Some(ProfileErrorReason::AmbiguousEntitlement),
        ),
        (
            vec![ValueRef::Map(&expired)],
            Some(ProfileErrorReason::NoMatchingEntitlement),
        ),
        (vec![], Some(ProfileErrorReason::NoMatchingEntitlement)),
    ] {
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
            LONG,
            false,
        )?;
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &fixture::Trust::default(),
                &fixture::Status::Good,
                &rules::KnownClassRules
            )),
            expected
        );
    }
    Ok(())
}
#[test]
fn missing_category_expiry_needs_explicit_fallback() -> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let entries = [ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("vehicle_category_code"),
        ValueRef::Text("B"),
    )])];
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
        LONG,
        false,
    )?;
    for (dates, expected) in [
        (
            CategoryDatePolicy::RequireCategoryExpiry,
            Some(ProfileErrorReason::MissingDisclosure(
                ProfileField::CategoryExpiryDate,
            )),
        ),
        (CategoryDatePolicy::AllowAdministrativeWindowFallback, None),
    ] {
        let policy = fixture::policy(
            ProfileKind::Iso2021,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::Iso { category_code: "B" },
                category_dates: dates,
            },
        );
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &fixture::Trust::default(),
                &fixture::Status::Good,
                &rules::KnownClassRules
            )),
            expected
        );
    }
    Ok(())
}
#[test]
fn european_requires_dedicated_namespace_and_assessed_admin_text() -> Result<(), support::TestError>
{
    let expiry = ValueRef::Text("2030-01-01");
    let entries = [ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
    ])];
    let trust = fixture::Trust {
        country: "MT",
        jurisdiction: None,
        authorization: IssuerAuthorization::European {
            attestation: EuropeanAttestationKind::PublicSectorAuthenticSource,
            acceptance: EuropeanAcceptanceBasis::NationalAcceptance,
        },
        ..Default::default()
    };
    let policy = fixture::policy(
        ProfileKind::European2026,
        ProfilePurpose::Driving {
            criterion: DrivingCriterion::European {
                category: EuVehicleCategory::B,
            },
            category_dates: CategoryDatePolicy::AllowAdministrativeWindowFallback,
        },
    );
    for (namespace, admin, expected) in [
        (
            mdoc_mdl::ISO_MDL_NAMESPACE,
            None,
            Some(ProfileErrorReason::MissingDisclosure(
                ProfileField::EuDrivingPrivileges,
            )),
        ),
        (mdoc_mdl::EU_MDL_NAMESPACE, None, None),
        (
            mdoc_mdl::EU_MDL_NAMESPACE,
            Some("national limitation"),
            Some(ProfileErrorReason::ConstraintsUnassessed),
        ),
    ] {
        let mut fields = vec![
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            ),
            (
                namespace,
                if namespace == mdoc_mdl::ISO_MDL_NAMESPACE {
                    "driving_privileges"
                } else {
                    "driving_privileges_eu"
                },
                ValueRef::Array(&entries),
            ),
        ];
        if let Some(text) = admin {
            fields.push((
                mdoc_mdl::EU_MDL_NAMESPACE,
                "administrative_information",
                ValueRef::Text(text),
            ));
        }
        let bytes = fixture::signed_response(&fields, LONG, false)?;
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &trust,
                &fixture::Status::Good,
                &rules::KnownClassRules
            )),
            expected
        );
    }
    Ok(())
}
#[test]
fn domestic_class_does_not_mean_european_d_and_global_restrictions_are_preserved()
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
    let class_entry = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_class"),
        ValueRef::Map(&class),
    )];
    let restriction = [ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("domestic_vehicle_restriction_description"),
        ValueRef::Text("corrective lenses"),
    )])];
    let global = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_restrictions"),
        ValueRef::Array(&restriction),
    )];
    for (global_present, expected) in [
        (false, None),
        (true, Some(ProfileErrorReason::ConstraintsUnassessed)),
    ] {
        let mut entries = vec![ValueRef::Map(&class_entry)];
        if global_present {
            entries.push(ValueRef::Map(&global));
        }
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
            LONG,
            false,
        )?;
        let policy = fixture::policy(
            ProfileKind::Aamva1_6,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::Domestic { class_code: "D" },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
        );
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &fixture::Trust::default(),
                &fixture::Status::Good,
                &rules::KnownClassRules
            )),
            expected
        );
        let wrong = fixture::policy(
            ProfileKind::Aamva1_6,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::European {
                    category: EuVehicleCategory::D,
                },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
        );
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &wrong,
                &fixture::Trust::default(),
                &fixture::Status::Good,
                &rules::KnownClassRules
            )),
            Some(ProfileErrorReason::InvalidDrivingCriterion)
        );
    }
    Ok(())
}
#[test]
fn draft_reserved_conditions_cannot_be_silently_dropped_from_driving_decisions()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let entries = [ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
        MapEntry::new(ValueRef::Text("future_condition"), ValueRef::Bool(true)),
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
        LONG,
        false,
    )?;
    let policy = fixture::policy(
        ProfileKind::Edition2Draft,
        ProfilePurpose::Driving {
            criterion: DrivingCriterion::Iso { category_code: "B" },
            category_dates: CategoryDatePolicy::RequireCategoryExpiry,
        },
    );
    assert_eq!(
        fixture::reason(fixture::assess(
            bytes.as_bytes(),
            &policy,
            &fixture::Trust::default(),
            &fixture::Status::Good,
            &rules::KnownClassRules
        )),
        Some(ProfileErrorReason::ConstraintsUnassessed)
    );
    Ok(())
}
