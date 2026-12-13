// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Qualified alternative selection, retention ownership and immutable request context.

use std::collections::BTreeMap;

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentElementAlternatives, DocumentRequestId,
    DocumentType, ElementAlternativeRule, ElementAlternativeSet, ElementAlternativesErrorReason,
    ElementIdentifier, ElementReference, ErrorReason, Namespace, ReaderError,
    RequestPlanErrorReason, RequestPlanProfile, RequestedElement, RequestedNamespace,
    RetentionIntent,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::assert_not_impl_any;

assert_not_impl_any!(ElementReference<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(ElementAlternativeSet<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(ElementAlternativeRule<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(DocumentElementAlternatives<'static>: Clone, Copy, core::fmt::Display);

fn reason<T>(result: Result<T, ReaderError>) -> Option<ErrorReason> {
    result.err().map(ReaderError::reason)
}
fn failure(value: ElementAlternativesErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::ElementAlternatives(value))
}

#[test]
fn ordered_alternatives_inherit_original_selection_and_share_targets_without_merging_intent()
-> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let ns = Namespace::new("synthetic.namespace")?;
    let first = ElementIdentifier::new("first")?;
    let second = ElementIdentifier::new("second")?;
    let target = ElementIdentifier::new("unrequested")?;
    let extra = ElementIdentifier::new("extra")?;
    let selected = [
        RequestedElement::new(&first, RetentionIntent::TransactionOnly),
        RequestedElement::new(&second, RetentionIntent::IntendToRetain),
    ];
    let groups = [RequestedNamespace::new(&ns, &selected)?];
    let documents = [DisclosureRequest::new(&doc, &groups)?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
    let sources = [
        ElementReference::new(&ns, &first),
        ElementReference::new(&ns, &second),
    ];
    let preferred = [ElementReference::new(&ns, &target)];
    let fallback = [
        ElementReference::new(&ns, &extra),
        ElementReference::new(&ns, &target),
    ];
    let sets = [
        ElementAlternativeSet::new(&preferred)?,
        ElementAlternativeSet::new(&fallback)?,
    ];
    let rules = [
        ElementAlternativeRule::new(&documents[0], &sources[0], &sets)?,
        ElementAlternativeRule::new(&documents[0], &sources[1], &sets)?,
    ];
    let bound = DocumentElementAlternatives::new(&plan, DocumentRequestId::new(0), &rules)?;
    assert!(core::ptr::eq(bound.request_plan(), &plan));
    assert!(core::ptr::eq(bound.request(), &documents[0]));
    assert_eq!(bound.document_id().value(), 0);
    assert_eq!(bound.rules().as_ptr(), rules.as_ptr());
    assert_eq!(bound.reference_count(), 6);
    assert_eq!(rules[0].reference_count(), 3);
    assert_eq!(rules[0].retention(), RetentionIntent::TransactionOnly);
    assert_eq!(rules[1].retention(), RetentionIntent::IntendToRetain);
    assert!(core::ptr::eq(rules[0].selection(), &selected[0]));
    assert!(core::ptr::eq(rules[1].selection(), &selected[1]));
    assert!(core::ptr::eq(rules[0].requested_element(), &sources[0]));
    assert_eq!(rules[0].alternative_sets().as_ptr(), sets.as_ptr());
    assert_eq!(sets[0].elements().as_ptr(), preferred.as_ptr());
    assert!(core::ptr::eq(preferred[0].namespace(), &ns));
    assert!(core::ptr::eq(preferred[0].identifier(), &target));
    assert!(documents[0].requested_element(&ns, &target).is_none());
    // Per-document requestInfo alone is not DeviceRequestInfo (DIS 10.2.2).
    assert_eq!(plan.wire_version(), "1.0");
    Ok(())
}

#[test]
fn source_lookup_uses_exact_qualified_utf8_and_independent_identifier_owners()
-> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let ns = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("é")?;
    let selected = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [RequestedNamespace::new(&ns, &selected)?];
    let request = DisclosureRequest::new(&doc, &groups)?;
    let target = [ElementReference::new(&ns, &id)];
    let sets = [ElementAlternativeSet::new(&target)?];
    for (namespace, identifier, present) in [
        ("synthetic.namespace", "é", true),
        ("synthetic.namespace", "e\u{301}", false),
        ("synthetic.namespace", "É", false),
        ("synthetic.other", "é", false),
    ] {
        let query_ns = Namespace::new(namespace)?;
        let query_id = ElementIdentifier::new(identifier)?;
        let source = ElementReference::new(&query_ns, &query_id);
        let result = ElementAlternativeRule::new(&request, &source, &sets);
        if present {
            assert!(core::ptr::eq(result?.selection(), &selected[0]));
        } else {
            assert_eq!(
                reason(result),
                failure(ElementAlternativesErrorReason::RequestedElementNotSelected)
            );
        }
    }
    Ok(())
}

#[test]
fn profile_index_and_exact_request_owner_are_checked_separately() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let ns = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let selected = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [RequestedNamespace::new(&ns, &selected)?];
    let documents = [
        DisclosureRequest::new(&doc, &groups)?,
        DisclosureRequest::new(&doc, &groups)?,
    ];
    let draft = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
    let old = DeviceRequestPlan::new(RequestPlanProfile::Iso2021, &documents, None)?;
    let source = ElementReference::new(&ns, &id);
    let targets = [ElementReference::new(&ns, &id)];
    let sets = [ElementAlternativeSet::new(&targets)?];
    let rules = [ElementAlternativeRule::new(&documents[1], &source, &sets)?];
    DocumentElementAlternatives::new(&draft, DocumentRequestId::new(1), &rules)?;
    assert_eq!(
        reason(DocumentElementAlternatives::new(
            &old,
            DocumentRequestId::new(1),
            &rules
        )),
        failure(ElementAlternativesErrorReason::DraftProfileRequired)
    );
    assert_eq!(
        reason(DocumentElementAlternatives::new(
            &draft,
            DocumentRequestId::new(0),
            &rules
        )),
        failure(ElementAlternativesErrorReason::WrongRequestContext)
    );
    for invalid in [2, 4_294_967_296, u64::MAX] {
        assert_eq!(
            reason(DocumentElementAlternatives::new(
                &draft,
                DocumentRequestId::new(invalid),
                &rules
            )),
            Some(ErrorReason::RequestPlan(
                RequestPlanErrorReason::DocumentReferenceOutOfRange
            ))
        );
    }
    Ok(())
}

#[test]
fn diagnostics_are_redacted_and_errors_have_fixed_stack_reasons() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic-sensitive-value")?;
    let ns = Namespace::new("synthetic-sensitive-value")?;
    let id = ElementIdentifier::new("synthetic-sensitive-value")?;
    let selected = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [RequestedNamespace::new(&ns, &selected)?];
    let documents = [DisclosureRequest::new(&doc, &groups)?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
    let source = ElementReference::new(&ns, &id);
    let targets = [ElementReference::new(&ns, &id)];
    let sets = [ElementAlternativeSet::new(&targets)?];
    let rules = [ElementAlternativeRule::new(&documents[0], &source, &sets)?];
    let bound = DocumentElementAlternatives::new(&plan, DocumentRequestId::new(0), &rules)?;
    for diagnostic in [
        format!("{source:?}"),
        format!("{:?}", sets[0]),
        format!("{:?}", rules[0]),
        format!("{bound:?}"),
    ] {
        assert!(diagnostic.contains("REDACTED"));
        assert!(!diagnostic.contains(id.as_str()));
    }
    assert_eq!(
        core::mem::size_of::<ReaderError>(),
        core::mem::size_of::<ErrorReason>()
    );
    for value in [
        ElementAlternativesErrorReason::EmptyElementSet,
        ElementAlternativesErrorReason::TooManyElements,
        ElementAlternativesErrorReason::DuplicateElement,
        ElementAlternativesErrorReason::EmptyAlternatives,
        ElementAlternativesErrorReason::TooManyAlternatives,
        ElementAlternativesErrorReason::RequestedElementNotSelected,
        ElementAlternativesErrorReason::EmptyRules,
        ElementAlternativesErrorReason::TooManyRules,
        ElementAlternativesErrorReason::DuplicateRequestedElement,
        ElementAlternativesErrorReason::TooManyTotalElements,
        ElementAlternativesErrorReason::WrongRequestContext,
        ElementAlternativesErrorReason::DraftProfileRequired,
    ] {
        let error = ReaderError::from(value);
        assert_eq!(error.reason(), ErrorReason::ElementAlternatives(value));
        assert!(!error.to_string().contains(id.as_str()));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn rule_membership_and_retention_agree_with_independent_map(input in proptest::collection::vec((0_u8..32, any::<bool>()), 1..17), query in 0_u8..40) {
        let expected: BTreeMap<u8, bool> = input.into_iter().collect();
        let doc = DocumentType::new("synthetic.document")?;
        let namespace = Namespace::new("synthetic.namespace")?;
        let names: Vec<ElementIdentifier> = expected.keys().map(|key| ElementIdentifier::new(&format!("synthetic_{key}"))).collect::<Result<_, _>>()?;
        let elements: Vec<RequestedElement<'_>> = names.iter().zip(expected.values()).map(|(name, retain)| RequestedElement::new(name, if *retain { RetentionIntent::IntendToRetain } else { RetentionIntent::TransactionOnly })).collect();
        let groups = [RequestedNamespace::new(&namespace, &elements)?];
        let request = DisclosureRequest::new(&doc, &groups)?;
        let query_id = ElementIdentifier::new(&format!("synthetic_{query}"))?;
        let source = ElementReference::new(&namespace, &query_id);
        let targets = [ElementReference::new(&namespace, &query_id)];
        let sets = [ElementAlternativeSet::new(&targets)?];
        let actual = ElementAlternativeRule::new(&request, &source, &sets);
        if let Some(retain) = expected.get(&query) {
            prop_assert_eq!(actual?.retention().intends_to_retain(), *retain);
        } else {
            prop_assert_eq!(reason(actual), failure(ElementAlternativesErrorReason::RequestedElementNotSelected));
        }
    }
}
