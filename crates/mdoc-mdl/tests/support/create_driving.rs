// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "shared synthetic class policy serves separate signed test binaries"
)]
use mdoc_mdl::{
    ConstraintAssessment, DomesticDrivingPrivilege, DrivingCriterion, DrivingEvaluationContext,
    DrivingPrivilege, MdlDrivingConstraintPolicy, ProfileKind,
};
/// Only the synthetic fixture's explicitly selected class meanings are reviewed.
/// This is not a national code dictionary or a deployable driving policy.
pub struct KnownClassRules;
impl MdlDrivingConstraintPolicy for KnownClassRules {
    fn assess_iso_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        if context.evaluated_at() != 1_700_000_001
            || context.claims().issuer_profile().subject().country() != Ok("US")
        {
            return ConstraintAssessment::Denied;
        }
        if let DrivingCriterion::Iso { category_code } = context.criterion()
            && *category_code == "B"
            && entry.vehicle_category_code().as_str() == *category_code
        {
            ConstraintAssessment::Satisfied
        } else {
            ConstraintAssessment::Unassessed
        }
    }
    fn assess_domestic_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DomesticDrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        if context.claims().issuer_profile().subject().country() != Ok("US") {
            return ConstraintAssessment::Denied;
        }
        if let (DrivingCriterion::Domestic { class_code }, Some(class)) =
            (context.criterion(), entry.vehicle_class())
            && *class_code == "D"
            && class.code().as_str() == *class_code
            && class.description().as_str() == "synthetic light vehicle class"
        {
            ConstraintAssessment::Satisfied
        } else {
            ConstraintAssessment::Unassessed
        }
    }
    fn assess_eu_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        entry: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        if context.profile() != ProfileKind::European2026
            || context.claims().issuer_profile().subject().country() != Ok("MT")
        {
            return ConstraintAssessment::Denied;
        }
        if let DrivingCriterion::European { category } = context.criterion()
            && category.as_str() == "B"
            && entry.vehicle_category_code().as_str() == category.as_str()
        {
            ConstraintAssessment::Satisfied
        } else {
            ConstraintAssessment::Unassessed
        }
    }
}
