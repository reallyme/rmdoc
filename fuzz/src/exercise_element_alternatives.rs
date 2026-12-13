// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentElementAlternatives, DocumentRequestId,
    DocumentType, ElementAlternativeRule, ElementAlternativeSet, ElementAlternativesErrorReason,
    ElementIdentifier, ElementReference, ErrorReason, MAX_ALTERNATIVE_SET_ELEMENTS,
    MAX_DOCUMENT_ALTERNATIVE_REFERENCES, MAX_DOCUMENT_ALTERNATIVE_RULES,
    MAX_ELEMENT_ALTERNATIVE_SETS, Namespace, ReaderError, RequestPlanProfile, RequestedElement,
    RequestedNamespace, RetentionIntent,
};

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

fn fixed_failure<T>(result: &Result<T, ReaderError>) -> Option<ErrorReason> {
    result.as_ref().err().map(|error| error.reason())
}
fn failure(value: ElementAlternativesErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::ElementAlternatives(value))
}

/// Exercise alternative metadata with a bounded synthetic, non-CBOR schema.
///
/// Flags choose draft, missing source, wrong namespace, wrong document owner and
/// retention. The next bytes choose set/rule counts; remaining pairs choose target
/// namespace and name. Independent tuple cardinality and count arithmetic predict
/// rejection. Staging stops immediately above each local limit; no protocol bytes
/// or personal data are parsed or copied by this oracle.
///
/// # Errors
/// Returns fixed model-preservation, typed rejection or test-schema reasons.
pub fn exercise_element_alternatives(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let mut bytes = input.iter();
    let flags = bytes.next().copied().unwrap_or(0);
    let set_count = usize::from(bytes.next().copied().unwrap_or(0)).min(
        MAX_ELEMENT_ALTERNATIVE_SETS
            .checked_add(1)
            .ok_or(InvariantReason::InvalidSchema)?,
    );
    let rule_count = usize::from(bytes.next().copied().unwrap_or(0)).min(
        MAX_DOCUMENT_ALTERNATIVE_RULES
            .checked_add(1)
            .ok_or(InvariantReason::InvalidSchema)?,
    );
    let staging = MAX_ALTERNATIVE_SET_ELEMENTS
        .checked_add(1)
        .ok_or(InvariantReason::InvalidSchema)?;
    let codes: Vec<(u8, u8)> = bytes
        .as_slice()
        .chunks(2)
        .take(staging)
        .map(|pair| (pair[0] & 1, pair.get(1).copied().unwrap_or(0)))
        .collect();
    let ns = Namespace::new("synthetic.namespace").map_err(|_| InvariantReason::InvalidSchema)?;
    let other = Namespace::new("synthetic.other").map_err(|_| InvariantReason::InvalidSchema)?;
    let target_names: Vec<ElementIdentifier> = codes
        .iter()
        .map(|(_, code)| ElementIdentifier::new(&format!("target_{code}")))
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let targets: Vec<ElementReference<'_>> = codes
        .iter()
        .zip(&target_names)
        .map(|((namespace, _), name)| {
            ElementReference::new(if *namespace == 0 { &ns } else { &other }, name)
        })
        .collect();
    let distinct: BTreeSet<(u8, u8)> = codes.iter().copied().collect();
    let expected = if codes.is_empty() {
        failure(ElementAlternativesErrorReason::EmptyElementSet)
    } else if codes.len() > MAX_ALTERNATIVE_SET_ELEMENTS {
        failure(ElementAlternativesErrorReason::TooManyElements)
    } else if distinct.len() != codes.len() {
        failure(ElementAlternativesErrorReason::DuplicateElement)
    } else {
        None
    };
    let set = ElementAlternativeSet::new(&targets);
    if fixed_failure(&set) != expected {
        return Err(InvariantReason::RejectionReason.into());
    }
    let Ok(set) = set else {
        return Ok(());
    };
    if set.elements().as_ptr() != targets.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    let sets: Vec<ElementAlternativeSet<'_>> = (0..set_count)
        .map(|_| ElementAlternativeSet::new(&targets))
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let source_count = rule_count.max(1);
    let names: Vec<ElementIdentifier> = (0..source_count)
        .map(|i| ElementIdentifier::new(&format!("selected_{i}")))
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let query_names: Vec<ElementIdentifier> = (0..source_count)
        .map(|i| {
            ElementIdentifier::new(&format!(
                "{}_{i}",
                if flags & 2 == 0 {
                    "selected"
                } else {
                    "missing"
                }
            ))
        })
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let retain = flags & 16 != 0;
    let selected: Vec<RequestedElement<'_>> = names
        .iter()
        .map(|name| {
            RequestedElement::new(
                name,
                if retain {
                    RetentionIntent::IntendToRetain
                } else {
                    RetentionIntent::TransactionOnly
                },
            )
        })
        .collect();
    let opposite: Vec<RequestedElement<'_>> = names
        .iter()
        .map(|name| {
            RequestedElement::new(
                name,
                if retain {
                    RetentionIntent::TransactionOnly
                } else {
                    RetentionIntent::IntendToRetain
                },
            )
        })
        .collect();
    let first =
        [RequestedNamespace::new(&ns, &selected).map_err(|_| InvariantReason::InvalidSchema)?];
    let second =
        [RequestedNamespace::new(&ns, &opposite).map_err(|_| InvariantReason::InvalidSchema)?];
    let doc =
        DocumentType::new("synthetic.document").map_err(|_| InvariantReason::InvalidSchema)?;
    let documents = [
        DisclosureRequest::new(&doc, &first).map_err(|_| InvariantReason::InvalidSchema)?,
        DisclosureRequest::new(&doc, &second).map_err(|_| InvariantReason::InvalidSchema)?,
    ];
    let profile = if flags & 1 != 0 {
        RequestPlanProfile::Edition2Draft
    } else {
        RequestPlanProfile::Iso2021
    };
    let plan = DeviceRequestPlan::new(profile, &documents, None)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let request_index = usize::from(flags & 8 != 0);
    let sources: Vec<ElementReference<'_>> = query_names
        .iter()
        .map(|name| ElementReference::new(if flags & 4 == 0 { &ns } else { &other }, name))
        .collect();
    let expected = if set_count == 0 {
        failure(ElementAlternativesErrorReason::EmptyAlternatives)
    } else if set_count > MAX_ELEMENT_ALTERNATIVE_SETS {
        failure(ElementAlternativesErrorReason::TooManyAlternatives)
    } else if flags & 6 != 0 {
        failure(ElementAlternativesErrorReason::RequestedElementNotSelected)
    } else {
        None
    };
    let probe = ElementAlternativeRule::new(&documents[request_index], &sources[0], &sets);
    if fixed_failure(&probe) != expected {
        return Err(InvariantReason::RejectionReason.into());
    }
    let Ok(probe) = probe else {
        return Ok(());
    };
    let per_rule = set_count
        .checked_mul(targets.len())
        .ok_or(InvariantReason::InvalidSchema)?;
    if probe.reference_count() != per_rule
        || probe.retention().intends_to_retain() != (retain ^ (request_index == 1))
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    let rules: Vec<ElementAlternativeRule<'_>> = sources
        .iter()
        .take(rule_count)
        .map(|source| ElementAlternativeRule::new(&documents[request_index], source, &sets))
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let total = per_rule
        .checked_mul(rule_count)
        .ok_or(InvariantReason::InvalidSchema)?;
    let expected = if profile == RequestPlanProfile::Iso2021 {
        failure(ElementAlternativesErrorReason::DraftProfileRequired)
    } else if rule_count == 0 {
        failure(ElementAlternativesErrorReason::EmptyRules)
    } else if rule_count > MAX_DOCUMENT_ALTERNATIVE_RULES {
        failure(ElementAlternativesErrorReason::TooManyRules)
    } else if request_index != 0 {
        failure(ElementAlternativesErrorReason::WrongRequestContext)
    } else if total > MAX_DOCUMENT_ALTERNATIVE_REFERENCES {
        failure(ElementAlternativesErrorReason::TooManyTotalElements)
    } else {
        None
    };
    let bound = DocumentElementAlternatives::new(&plan, DocumentRequestId::new(0), &rules);
    if fixed_failure(&bound) != expected {
        return Err(InvariantReason::RejectionReason.into());
    }
    if let Ok(bound) = bound {
        if bound.reference_count() != total
            || bound.rules().as_ptr() != rules.as_ptr()
            || !core::ptr::eq(bound.request(), &documents[0])
            || !core::ptr::eq(bound.request_plan(), &plan)
            || plan.wire_version() != "1.0"
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        for (index, rule) in bound.rules().iter().enumerate() {
            if !core::ptr::eq(rule.selection(), &selected[index])
                || rule.retention().intends_to_retain() != retain
                || !core::ptr::eq(rule.requested_element(), &sources[index])
                || rule.alternative_sets().as_ptr() != sets.as_ptr()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
    }
    Ok(())
}
