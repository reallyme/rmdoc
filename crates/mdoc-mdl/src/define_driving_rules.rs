// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DomesticDrivingPrivilege, DomesticVehicleCode, DrivingEvaluationContext, DrivingPrivilege,
    EuVehicleCategory, MdlText, PrivilegeCode,
};

/// Local category-date policy; absent dates never silently mean perpetual rights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CategoryDatePolicy {
    /// Each selected category/class must disclose an expiry date.
    RequireCategoryExpiry,
    /// Explicitly allow the checked administrative licence window to bound missing dates.
    AllowAdministrativeWindowFallback,
}
/// Exact requested category representation; no ISO/domestic/EU class conversion.
pub enum DrivingCriterion<'a> {
    /// Exact ISO namespace vehicle category code.
    Iso {
        /// Requested code, interpreted under this issuer's selected rules.
        category_code: &'a str,
    },
    /// Exact AAMVA domestic class code, scoped to this trusted issuer jurisdiction.
    Domestic {
        /// Requested domestic code; for example D is not automatically EU D.
        class_code: &'a str,
    },
    /// Dedicated EU namespace Article 6 vehicle category.
    European {
        /// Requested category; equivalences are not synthesized.
        category: EuVehicleCategory,
    },
}
/// Trusted jurisdictional rule outcome. Unknown conditions never grant rights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConstraintAssessment {
    /// The exact condition has been interpreted and satisfied for this transaction.
    Satisfied,
    /// The interpreted condition denies the requested use.
    Denied,
    /// Dictionary, context or evidence is insufficient to decide.
    Unassessed,
}
/// Injected jurisdictional code dictionaries and transaction-specific evidence.
/// The selected category and every disclosed condition need a positive assessment.
/// Methods default to unassessed so a new condition cannot silently broaden rights.
/// The adapter owns jurisdictional class meaning, supplementary credential fields
/// and vehicle/transaction evidence. Return unassessed when required evidence is
/// undisclosed or cannot be interpreted; an uncoded entry is not an exemption.
pub trait MdlDrivingConstraintPolicy {
    /// Assess the exact selected ISO category under issuer-jurisdiction rules.
    /// A category with no codes still needs an explicit applicability decision.
    fn assess_iso_entitlement(
        &self,
        _context: &DrivingEvaluationContext<'_>,
        _privilege: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        ConstraintAssessment::Unassessed
    }
    /// Assess the selected domestic class, including its code and description.
    fn assess_domestic_entitlement(
        &self,
        _context: &DrivingEvaluationContext<'_>,
        _privilege: &DomesticDrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        ConstraintAssessment::Unassessed
    }
    /// Assess the selected EU category for the requested transaction.
    fn assess_eu_entitlement(
        &self,
        _context: &DrivingEvaluationContext<'_>,
        _privilege: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        ConstraintAssessment::Unassessed
    }
    /// Interpret the complete original ISO code/sign/value under this issuer's rules.
    fn assess_iso_code(
        &self,
        _context: &DrivingEvaluationContext<'_>,
        _privilege: &DrivingPrivilege<'_>,
        _code: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        ConstraintAssessment::Unassessed
    }
    /// Interpret an AAMVA restriction, including description-only restrictions.
    fn assess_domestic_restriction(
        &self,
        _context: &DrivingEvaluationContext<'_>,
        _privilege: &DomesticDrivingPrivilege<'_>,
        _code: &DomesticVehicleCode<'_>,
    ) -> ConstraintAssessment {
        ConstraintAssessment::Unassessed
    }
    /// Interpret every AAMVA endorsement; presence alone does not prove applicability.
    fn assess_domestic_endorsement(
        &self,
        _context: &DrivingEvaluationContext<'_>,
        _privilege: &DomesticDrivingPrivilege<'_>,
        _code: &DomesticVehicleCode<'_>,
    ) -> ConstraintAssessment {
        ConstraintAssessment::Unassessed
    }
    /// Interpret the complete EU code under the applicable Union/national dictionary.
    fn assess_eu_code(
        &self,
        _context: &DrivingEvaluationContext<'_>,
        _privilege: &DrivingPrivilege<'_>,
        _code: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        ConstraintAssessment::Unassessed
    }
    /// Assess disclosed EU administrative text before an entitlement is accepted.
    fn assess_administrative_information(
        &self,
        _context: &DrivingEvaluationContext<'_>,
        _text: &MdlText<'_>,
    ) -> ConstraintAssessment {
        ConstraintAssessment::Unassessed
    }
}
/// Explicit no-dictionary selection. Every driving entitlement remains unassessed.
/// Useful for identification/age purposes; it never grants a driving right.
#[derive(Debug)]
pub struct NoDrivingConstraintRules;
impl MdlDrivingConstraintPolicy for NoDrivingConstraintRules {}
