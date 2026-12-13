// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Alternative-generation policy and exact/over local work limits.

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentElementAlternatives, DocumentRequestId,
    DocumentType, ElementAlternativeRule, ElementAlternativeSet, ElementAlternativesErrorReason,
    ElementIdentifier, ElementReference, ErrorReason, MAX_ALTERNATIVE_SET_ELEMENTS,
    MAX_DOCUMENT_ALTERNATIVE_REFERENCES, MAX_DOCUMENT_ALTERNATIVE_RULES,
    MAX_ELEMENT_ALTERNATIVE_SETS, Namespace, ReaderError, RequestPlanProfile, RequestedElement,
    RequestedNamespace, RetentionIntent,
};

fn reason<T>(result: Result<T, ReaderError>) -> Option<ErrorReason> {
    result.err().map(ReaderError::reason)
}
fn failure(value: ElementAlternativesErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::ElementAlternatives(value))
}

#[test]
fn alternative_sets_are_nonempty_bounded_and_qualified_duplicates_are_local_policy()
-> Result<(), ReaderError> {
    assert_eq!(
        reason(ElementAlternativeSet::new(&[])),
        failure(ElementAlternativesErrorReason::EmptyElementSet)
    );
    let ns = Namespace::new("synthetic.namespace")?;
    let another_ns = Namespace::new("synthetic.other")?;
    let count = MAX_ALTERNATIVE_SET_ELEMENTS
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let names: Vec<ElementIdentifier> = (0..count)
        .map(|i| ElementIdentifier::new(&format!("synthetic_{i}")))
        .collect::<Result<_, _>>()?;
    let references: Vec<ElementReference<'_>> = names
        .iter()
        .map(|id| ElementReference::new(&ns, id))
        .collect();
    ElementAlternativeSet::new(&references[..MAX_ALTERNATIVE_SET_ELEMENTS])?;
    assert_eq!(
        reason(ElementAlternativeSet::new(&references)),
        failure(ElementAlternativesErrorReason::TooManyElements)
    );
    let same_ns = Namespace::new(ns.as_str())?;
    let same_id = ElementIdentifier::new(names[0].as_str())?;
    let duplicate = [
        ElementReference::new(&ns, &names[0]),
        ElementReference::new(&same_ns, &same_id),
    ];
    assert_eq!(
        reason(ElementAlternativeSet::new(&duplicate)),
        failure(ElementAlternativesErrorReason::DuplicateElement)
    );
    let qualified = [
        ElementReference::new(&ns, &names[0]),
        ElementReference::new(&another_ns, &names[0]),
    ];
    ElementAlternativeSet::new(&qualified)?;
    Ok(())
}

#[test]
fn rule_set_counts_and_document_rule_counts_have_separate_limits() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let ns = Namespace::new("synthetic.namespace")?;
    let count = MAX_DOCUMENT_ALTERNATIVE_RULES
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let names: Vec<ElementIdentifier> = (0..count)
        .map(|i| ElementIdentifier::new(&format!("synthetic_{i}")))
        .collect::<Result<_, _>>()?;
    let elements: Vec<RequestedElement<'_>> = names
        .iter()
        .map(|id| RequestedElement::new(id, RetentionIntent::TransactionOnly))
        .collect();
    let groups = [RequestedNamespace::new(&ns, &elements)?];
    let documents = [DisclosureRequest::new(&doc, &groups)?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
    let sources: Vec<ElementReference<'_>> = names
        .iter()
        .map(|id| ElementReference::new(&ns, id))
        .collect();
    let targets = [ElementReference::new(&ns, &names[0])];
    let over_sets = MAX_ELEMENT_ALTERNATIVE_SETS
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let sets: Vec<ElementAlternativeSet<'_>> = (0..over_sets)
        .map(|_| ElementAlternativeSet::new(&targets))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        reason(ElementAlternativeRule::new(&documents[0], &sources[0], &[])),
        failure(ElementAlternativesErrorReason::EmptyAlternatives)
    );
    assert_eq!(
        ElementAlternativeRule::new(
            &documents[0],
            &sources[0],
            &sets[..MAX_ELEMENT_ALTERNATIVE_SETS]
        )?
        .reference_count(),
        MAX_ELEMENT_ALTERNATIVE_SETS
    );
    assert_eq!(
        reason(ElementAlternativeRule::new(
            &documents[0],
            &sources[0],
            &sets
        )),
        failure(ElementAlternativesErrorReason::TooManyAlternatives)
    );
    let one_set = &sets[..1];
    let rules: Vec<ElementAlternativeRule<'_>> = sources
        .iter()
        .map(|source| ElementAlternativeRule::new(&documents[0], source, one_set))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        reason(DocumentElementAlternatives::new(
            &plan,
            DocumentRequestId::new(0),
            &[]
        )),
        failure(ElementAlternativesErrorReason::EmptyRules)
    );
    assert_eq!(
        DocumentElementAlternatives::new(
            &plan,
            DocumentRequestId::new(0),
            &rules[..MAX_DOCUMENT_ALTERNATIVE_RULES]
        )?
        .rules()
        .len(),
        MAX_DOCUMENT_ALTERNATIVE_RULES
    );
    assert_eq!(
        reason(DocumentElementAlternatives::new(
            &plan,
            DocumentRequestId::new(0),
            &rules
        )),
        failure(ElementAlternativesErrorReason::TooManyRules)
    );
    // Repeating a source is invalid even when alternative sets are shared.
    let duplicate = [
        ElementAlternativeRule::new(&documents[0], &sources[0], one_set)?,
        ElementAlternativeRule::new(&documents[0], &sources[0], one_set)?,
    ];
    assert_eq!(
        reason(DocumentElementAlternatives::new(
            &plan,
            DocumentRequestId::new(0),
            &duplicate
        )),
        failure(ElementAlternativesErrorReason::DuplicateRequestedElement)
    );
    Ok(())
}

#[test]
fn aggregate_counts_include_repeated_alternatives_and_accept_exact_limit() -> Result<(), ReaderError>
{
    let doc = DocumentType::new("synthetic.document")?;
    let ns = Namespace::new("synthetic.namespace")?;
    let names: Vec<ElementIdentifier> = (0..MAX_ALTERNATIVE_SET_ELEMENTS)
        .map(|i| ElementIdentifier::new(&format!("synthetic_{i}")))
        .collect::<Result<_, _>>()?;
    let elements = [
        RequestedElement::new(&names[0], RetentionIntent::TransactionOnly),
        RequestedElement::new(&names[1], RetentionIntent::IntendToRetain),
    ];
    let groups = [RequestedNamespace::new(&ns, &elements)?];
    let documents = [DisclosureRequest::new(&doc, &groups)?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
    let sources = [
        ElementReference::new(&ns, &names[0]),
        ElementReference::new(&ns, &names[1]),
    ];
    let targets: Vec<ElementReference<'_>> = names
        .iter()
        .map(|id| ElementReference::new(&ns, id))
        .collect();
    let sets: Vec<ElementAlternativeSet<'_>> = (0..MAX_ELEMENT_ALTERNATIVE_SETS)
        .map(|_| ElementAlternativeSet::new(&targets))
        .collect::<Result<_, _>>()?;
    let one = [ElementAlternativeSet::new(&targets[..1])?];
    let rules = [
        ElementAlternativeRule::new(&documents[0], &sources[0], &sets)?,
        ElementAlternativeRule::new(&documents[0], &sources[1], &one)?,
    ];
    assert_eq!(
        DocumentElementAlternatives::new(&plan, DocumentRequestId::new(0), &rules[..1])?
            .reference_count(),
        MAX_DOCUMENT_ALTERNATIVE_REFERENCES
    );
    assert_eq!(
        reason(DocumentElementAlternatives::new(
            &plan,
            DocumentRequestId::new(0),
            &rules
        )),
        failure(ElementAlternativesErrorReason::TooManyTotalElements)
    );
    Ok(())
}
