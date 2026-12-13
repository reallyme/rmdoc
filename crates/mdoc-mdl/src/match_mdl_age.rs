// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_age_binding::AgeCandidate;
use crate::evaluate_age::{AgeIntervalAccumulator, THRESHOLD_COUNT};
use crate::{
    AgeBindingErrorReason as Reason, ISO_MDL_NAMESPACE, IsoAttribute, IsoAttributeValue,
    MdlDocument, MdlError, MdlErrorReason, ParsedIsoAttribute, UnverifiedMdlAgeMatch,
};
use mdoc_core::{DocumentElementAlternatives, UnverifiedDisclosureMatch};
/// 2021 7.2.5 / DIS 13.4.6 recommend at most two returned statements.
pub(crate) const RECOMMENDED_RETURNED_AGES: usize = 2;

pub(crate) fn threshold(namespace: &str, identifier: &str) -> Result<Option<u8>, MdlError> {
    if namespace != ISO_MDL_NAMESPACE {
        return Ok(None);
    }
    Ok(match IsoAttribute::from_identifier(identifier)? {
        Some(IsoAttribute::AgeOver(age)) => Some(age),
        _ => None,
    })
}
pub(crate) fn alternatives<'a>(
    coverage: &'a UnverifiedDisclosureMatch<'a>,
) -> Option<&'a DocumentElementAlternatives<'a>> {
    coverage
        .request()
        .information()?
        .documents()
        .iter()
        .find(|v| v.document_id() == coverage.request_id())?
        .options()
        .alternatives
}
/// Bind safe age equivalence to actual original requests and disclosed values.
/// 2021 7.2.5 / DIS 13.4.6 permit true>=requested or false<=requested.
/// Reuse existing mDL parsing and interval consistency; no copy of raw PII bytes.
/// Nearest selection is among disclosed candidates only. A reader cannot prove
/// that a selectively undisclosed stored statement would not have been closer.
/// # Errors
/// Return fixed context, target/syntax/count, allocation or contradictory-value reasons.
pub fn match_mdl_age_disclosures<'a>(
    coverage: &'a UnverifiedDisclosureMatch<'a>,
    mdl: &'a MdlDocument<'a>,
) -> Result<UnverifiedMdlAgeMatch<'a>, MdlError> {
    if !core::ptr::eq(coverage.document(), mdl.document()) {
        return Err(Reason::ContextMismatch.into());
    }
    let selection = coverage.request().plan().document(coverage.request_id())?;
    let direct = crate::validate_request_policy::count_requested_ages(selection)?;
    let mut has_age = direct > 0;
    if let Some(alternatives) = alternatives(coverage) {
        for rule in alternatives.rules() {
            for set in rule.alternative_sets() {
                for target in set.elements() {
                    has_age |=
                        threshold(target.namespace().as_str(), target.identifier().as_str())?
                            .is_some();
                }
            }
        }
    }
    if !has_age {
        return Err(Reason::NoAgeTargets.into());
    }
    let mut candidates = Vec::new();
    candidates
        .try_reserve_exact(THRESHOLD_COUNT)
        .map_err(|_| MdlErrorReason::AllocationFailed)?;
    let mut interval = AgeIntervalAccumulator::new();
    for (position, field) in coverage.disclosures().enumerate() {
        if let Some(age) = threshold(field.namespace(), field.identifier())? {
            let attribute = ParsedIsoAttribute::parse(
                field.identifier(),
                field.value_cbor(),
                mdl.document().response().encoding_profile(),
            )?;
            let IsoAttributeValue::Flag(flag) = attribute.value() else {
                return Err(MdlErrorReason::ProviderContract.into());
            };
            if candidates.len() >= THRESHOLD_COUNT {
                return Err(MdlErrorReason::ResourceLimit.into());
            }
            let candidate = AgeCandidate {
                disclosure_position: position,
                threshold: age,
                answer: flag.value()?,
            };
            interval.add(age, candidate.answer)?;
            candidates.push(candidate);
        }
    }
    // Validate the whole disclosed interval even if no particular query has yet
    // been selected. Contradictory claims must not be hidden by witness ordering.
    interval.conclusion(0)?;
    Ok(UnverifiedMdlAgeMatch {
        coverage,
        mdl,
        candidates,
        interval,
    })
}
