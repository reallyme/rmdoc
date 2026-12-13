// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Driving rules receive no unauthenticated, revoked, expired or ambiguous entry.
#[path = "support/create_profile.rs"]
mod fixture;
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use core::cell::Cell;
use mdoc_mdl::{
    CategoryDatePolicy, ConstraintAssessment, DrivingCriterion, DrivingEvaluationContext,
    DrivingPrivilege, MdlDrivingConstraintPolicy, ProfileErrorReason, ProfileKind, ProfilePurpose,
    ProfileTrustErrorReason,
};
struct Rules(Cell<bool>);
impl MdlDrivingConstraintPolicy for Rules {
    fn assess_iso_entitlement(
        &self,
        _: &DrivingEvaluationContext<'_>,
        _: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.0.set(true);
        ConstraintAssessment::Satisfied
    }
}
#[test]
fn authentication_status_and_unique_current_selection_precede_rule_callbacks()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let expired = ValueRef::Text("2023-11-13");
    for scenario in 0..7 {
        let selected_expiry = if scenario == 5 { &expired } else { &expiry };
        let entry = [
            MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
            MapEntry::new(
                ValueRef::Text("expiry_date"),
                ValueRef::Tag(1004, selected_expiry),
            ),
        ];
        let mut entries = vec![ValueRef::Map(&entry)];
        if scenario == 4 {
            entries.push(ValueRef::Map(&entry));
        }
        let fields = [
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "age_over_21",
                ValueRef::Bool(true),
            ),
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
        ];
        let bytes = fixture::signed_response(&fields, "2023-11-15T00:13:20Z", scenario == 6)?;
        let policy = fixture::policy(
            ProfileKind::Iso2021,
            ProfilePurpose::Driving {
                criterion: DrivingCriterion::Iso {
                    category_code: if scenario == 3 { "C" } else { "B" },
                },
                category_dates: CategoryDatePolicy::RequireCategoryExpiry,
            },
        );
        let trust = fixture::Trust {
            reject: scenario == 0,
            wrong_key: scenario == 1,
            ..Default::default()
        };
        let status = if scenario == 2 {
            fixture::Status::Revoked
        } else {
            fixture::Status::Good
        };
        let rules = Rules(Cell::new(false));
        let expected = match scenario {
            0 => ProfileErrorReason::Trust(ProfileTrustErrorReason::Untrusted),
            1 | 6 => ProfileErrorReason::Authentication(
                mdoc_verifier::VerificationErrorReason::IssuerAuthenticationFailed.into(),
            ),
            2 => ProfileErrorReason::CredentialRevoked,
            4 => ProfileErrorReason::AmbiguousEntitlement,
            _ => ProfileErrorReason::NoMatchingEntitlement,
        };
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &trust,
                &status,
                &rules
            )),
            Some(expected)
        );
        assert!(!rules.0.get());
    }
    Ok(())
}
