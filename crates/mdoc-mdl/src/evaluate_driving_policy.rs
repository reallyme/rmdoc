// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::evaluate_profile_rules::{encoding, issuer_field};
use crate::{
    AAMVA_NAMESPACE, AuthenticatedMdlClaims, CategoryDatePolicy, ConstraintAssessment,
    DomesticDrivingPrivilege, DomesticDrivingPrivileges, DrivingCriterion,
    DrivingEvaluationContext, DrivingPrivilege, DrivingPrivileges, EU_MDL_NAMESPACE,
    EuDrivingPrivileges, ISO_MDL_NAMESPACE, MdlDate, MdlDateKind, MdlDrivingConstraintPolicy,
    MdlPolicyClock, PrivilegeCode, ProfileError, ProfileErrorReason, ProfileField, ProfileKind,
};

fn assessed(value: ConstraintAssessment) -> Result<(), ProfileError> {
    match value {
        ConstraintAssessment::Satisfied => Ok(()),
        ConstraintAssessment::Denied => Err(ProfileErrorReason::ConstraintDenied.into()),
        ConstraintAssessment::Unassessed => Err(ProfileErrorReason::ConstraintsUnassessed.into()),
    }
}
fn current(
    issue: Option<&MdlDate<'_>>,
    expiry: Option<&MdlDate<'_>>,
    policy: CategoryDatePolicy,
    context: &DrivingEvaluationContext<'_>,
) -> Result<bool, ProfileError> {
    let today = context.issuer_calendar_day().as_str()?;
    // All supported category structures use full-date, independent of the global
    // administrative date carrier. Reuse the trusted context's single calendar day.
    if let Some(issue) = issue {
        if issue.kind() != MdlDateKind::FullDate {
            return Err(ProfileErrorReason::ProviderContract.into());
        }
        if issue.as_str() > today {
            return Ok(false);
        }
    }
    match expiry {
        Some(expiry) if expiry.kind() == MdlDateKind::FullDate => Ok(expiry.as_str() >= today),
        Some(_) => Err(ProfileErrorReason::ProviderContract.into()),
        None if policy == CategoryDatePolicy::AllowAdministrativeWindowFallback => Ok(true),
        None => Err(ProfileErrorReason::MissingDisclosure(ProfileField::CategoryExpiryDate).into()),
    }
}
pub(crate) fn check_driving(
    claims: &AuthenticatedMdlClaims<'_>,
    kind: ProfileKind,
    criterion: &DrivingCriterion<'_>,
    dates: CategoryDatePolicy,
    clock: &impl MdlPolicyClock,
    now: u64,
    rules: &impl MdlDrivingConstraintPolicy,
) -> Result<(), ProfileError> {
    const MAX_REQUESTED_CLASS_BYTES: usize = 256;
    let code = match criterion {
        DrivingCriterion::Iso { category_code } => *category_code,
        DrivingCriterion::Domestic { class_code } => *class_code,
        DrivingCriterion::European { category } => category.as_str(),
    };
    if code.is_empty() || code.len() > MAX_REQUESTED_CLASS_BYTES {
        return Err(ProfileErrorReason::InvalidDrivingCriterion.into());
    }
    let context = DrivingEvaluationContext::new(claims, kind, criterion, clock, now)?;
    match criterion {
        DrivingCriterion::Iso { .. } if kind != ProfileKind::European2026 => {
            let field = issuer_field(claims, ISO_MDL_NAMESPACE, "driving_privileges")?.ok_or(
                ProfileErrorReason::MissingDisclosure(ProfileField::IsoDrivingPrivileges),
            )?;
            let privileges = DrivingPrivileges::parse(field.encoded, encoding(claims))?;
            check_categories(
                &context,
                privileges.iter()?,
                code,
                dates,
                |entry| rules.assess_iso_entitlement(&context, entry),
                |entry, condition| rules.assess_iso_code(&context, entry, condition),
            )
        }
        DrivingCriterion::Domestic { .. }
            if matches!(
                kind,
                ProfileKind::Aamva1_6 | ProfileKind::UsRealId | ProfileKind::UsRealIdFederalWaiver
            ) =>
        {
            check_domestic(&context, code, dates, rules)
        }
        DrivingCriterion::European { .. } if kind == ProfileKind::European2026 => {
            let field = issuer_field(claims, EU_MDL_NAMESPACE, "driving_privileges_eu")?.ok_or(
                ProfileErrorReason::MissingDisclosure(ProfileField::EuDrivingPrivileges),
            )?;
            let privileges = EuDrivingPrivileges::parse(field.encoded, encoding(claims))?;
            check_categories(
                &context,
                privileges.iter()?,
                code,
                CategoryDatePolicy::RequireCategoryExpiry,
                |entry| rules.assess_eu_entitlement(&context, entry),
                |entry, condition| rules.assess_eu_code(&context, entry, condition),
            )?;
            if let Some(field) =
                issuer_field(claims, EU_MDL_NAMESPACE, "administrative_information")?
            {
                let text = crate::ParsedEuAttribute::parse(
                    field.identifier,
                    field.encoded,
                    encoding(claims),
                )?;
                let crate::EuAttributeValue::AdministrativeInformation(text) = text.value() else {
                    return Err(ProfileErrorReason::ProviderContract.into());
                };
                if !text.as_str().is_empty() {
                    assessed(rules.assess_administrative_information(&context, text))?;
                }
            }
            Ok(())
        }
        _ => Err(ProfileErrorReason::InvalidDrivingCriterion.into()),
    }
}
// Selecting a unique active entry precedes assessment: do not choose whichever
// repeated category happens to have fewer conditions. Expired history may coexist.
fn check_categories<'a>(
    context: &DrivingEvaluationContext<'_>,
    entries: crate::DrivingPrivilegesIter<'a>,
    code: &str,
    dates: CategoryDatePolicy,
    entitlement: impl Fn(&DrivingPrivilege<'_>) -> ConstraintAssessment,
    assess: impl Fn(&DrivingPrivilege<'_>, &PrivilegeCode<'_>) -> ConstraintAssessment,
) -> Result<(), ProfileError> {
    let claims = context.claims();
    let mut selected = None;
    for entry in entries {
        let entry = entry?;
        if entry.vehicle_category_code().as_str() == code
            && current(entry.issue_date(), entry.expiry_date(), dates, context)?
        {
            if selected.is_some() {
                return Err(ProfileErrorReason::AmbiguousEntitlement.into());
            }
            selected = Some(entry);
        }
    }
    let entry = selected.ok_or(ProfileErrorReason::NoMatchingEntitlement)?;
    known_conditions(
        entry.as_encoded(),
        &[
            "vehicle_category_code",
            "issue_date",
            "expiry_date",
            "codes",
        ],
        claims,
    )?;
    assess_entitlement(entitlement(&entry))?;
    if let Some(codes) = entry.codes() {
        for code in codes.iter()? {
            let code = code?;
            known_conditions(code.as_encoded(), &["code", "sign", "value"], claims)?;
            assessed(assess(&entry, &code))?;
        }
    }
    Ok(())
}
fn check_domestic(
    context: &DrivingEvaluationContext<'_>,
    code: &str,
    dates: CategoryDatePolicy,
    rules: &impl MdlDrivingConstraintPolicy,
) -> Result<(), ProfileError> {
    let claims = context.claims();
    let field = issuer_field(claims, AAMVA_NAMESPACE, "domestic_driving_privileges")?.ok_or(
        ProfileErrorReason::MissingDisclosure(ProfileField::DomesticDrivingPrivileges),
    )?;
    let privileges = DomesticDrivingPrivileges::parse(field.encoded, encoding(claims))?;
    let mut selected = None;
    for entry in privileges.iter()? {
        let entry = entry?;
        if let Some(class) = entry.vehicle_class()
            && class.code().as_str() == code
            && current(class.issue_date(), class.expiry_date(), dates, context)?
        {
            if selected.is_some() {
                return Err(ProfileErrorReason::AmbiguousEntitlement.into());
            }
            selected = Some(entry);
        }
    }
    let entry = selected.ok_or(ProfileErrorReason::NoMatchingEntitlement)?;
    assess_entitlement(rules.assess_domestic_entitlement(context, &entry))?;
    assess_domestic_entry(context, &entry, rules)?;
    // Class-less restriction entries cannot be silently discarded while accepting
    // another class. Treat them conservatively as credential-wide conditions.
    for entry in privileges.iter()? {
        let entry = entry?;
        if entry.vehicle_class().is_none() {
            assess_domestic_entry(context, &entry, rules)?;
        }
    }
    Ok(())
}
fn assess_domestic_entry(
    context: &DrivingEvaluationContext<'_>,
    entry: &DomesticDrivingPrivilege<'_>,
    rules: &impl MdlDrivingConstraintPolicy,
) -> Result<(), ProfileError> {
    if let Some(codes) = entry.restrictions() {
        for code in codes.iter()? {
            assessed(rules.assess_domestic_restriction(context, entry, &code?))?;
        }
    }
    if let Some(codes) = entry.endorsements() {
        for code in codes.iter()? {
            assessed(rules.assess_domestic_endorsement(context, entry, &code?))?;
        }
    }
    Ok(())
}
impl core::fmt::Debug for DrivingCriterion<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DrivingCriterion(REDACTED)")
    }
}
impl core::fmt::Debug for crate::ProfilePurpose<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProfilePurpose(REDACTED)")
    }
}

fn known_conditions(
    encoded: &[u8],
    allowed: &[&str],
    claims: &AuthenticatedMdlClaims<'_>,
) -> Result<(), ProfileError> {
    // Draft RFU members remain readable, but their future semantics may restrict
    // an entitlement. A current rule evaluator cannot silently discard them.
    let item = crate::parse_wire::value(encoded, encoding(claims))?;
    crate::parse_wire::fields(&item, allowed, mdoc_core::IsoEncodingProfile::Iso2021).map_err(
        |error| {
            if error.reason() == crate::MdlErrorReason::UnexpectedField {
                ProfileErrorReason::ConstraintsUnassessed.into()
            } else {
                error.into()
            }
        },
    )
}

// ISO/IEC 18013-5:2021 7.2.4 references category semantics in Part 1 Annex B.
// Matching a received code is insufficient to decide jurisdictional applicability.
// Requiring a positive adapter decision is this reader's fail-closed local policy.
fn assess_entitlement(value: ConstraintAssessment) -> Result<(), ProfileError> {
    match value {
        ConstraintAssessment::Satisfied => Ok(()),
        ConstraintAssessment::Denied => Err(ProfileErrorReason::EntitlementDenied.into()),
        ConstraintAssessment::Unassessed => Err(ProfileErrorReason::EntitlementUnassessed.into()),
    }
}
