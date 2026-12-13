// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Qualified request membership, original borrows and index-scoped retention metadata.

use std::collections::BTreeMap;

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentType, ElementIdentifier,
    ErrorReason, Namespace, ReaderError, RequestErrorReason, RequestPlanErrorReason,
    RequestPlanProfile, RequestedElement, RequestedNamespace, RetentionIntent,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};

#[test]
fn selected_transaction_only_is_distinct_from_unrequested() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let other_namespace = Namespace::new("synthetic.other")?;
    let first = ElementIdentifier::new("first")?;
    let second = ElementIdentifier::new("second")?;
    let absent = ElementIdentifier::new("absent")?;
    let elements = [
        RequestedElement::new(&first, RetentionIntent::TransactionOnly),
        RequestedElement::new(&second, RetentionIntent::IntendToRetain),
    ];
    let groups = [RequestedNamespace::new(&namespace, &elements)?];
    let request = DisclosureRequest::new(&doc, &groups)?;
    let transaction_only = request
        .requested_element(&namespace, &first)
        .ok_or(RequestErrorReason::EmptyElements)?;
    let retain = request
        .requested_element(&namespace, &second)
        .ok_or(RequestErrorReason::EmptyElements)?;
    assert!(core::ptr::eq(transaction_only, &elements[0]));
    assert!(core::ptr::eq(retain, &elements[1]));
    assert_eq!(
        transaction_only.retention(),
        RetentionIntent::TransactionOnly
    );
    assert_eq!(retain.retention(), RetentionIntent::IntendToRetain);
    assert!(request.requested_element(&namespace, &absent).is_none());
    assert!(
        request
            .requested_element(&other_namespace, &first)
            .is_none()
    );
    Ok(())
}

#[test]
fn same_element_names_are_scoped_to_exact_namespace_bytes() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let composed = Namespace::new("é")?;
    let decomposed = Namespace::new("e\u{301}")?;
    let unknown = Namespace::new("É")?;
    let name = ElementIdentifier::new("Field")?;
    let different_case = ElementIdentifier::new("field")?;
    let first = [RequestedElement::new(
        &name,
        RetentionIntent::TransactionOnly,
    )];
    let second = [RequestedElement::new(
        &name,
        RetentionIntent::IntendToRetain,
    )];
    let groups = [
        RequestedNamespace::new(&composed, &first)?,
        RequestedNamespace::new(&decomposed, &second)?,
    ];
    let request = DisclosureRequest::new(&doc, &groups)?;
    assert_eq!(
        request
            .requested_element(&composed, &name)
            .map(RequestedElement::retention),
        Some(RetentionIntent::TransactionOnly)
    );
    assert_eq!(
        request
            .requested_element(&decomposed, &name)
            .map(RequestedElement::retention),
        Some(RetentionIntent::IntendToRetain)
    );
    assert!(request.requested_element(&unknown, &name).is_none());
    assert!(
        request
            .requested_element(&composed, &different_case)
            .is_none()
    );
    Ok(())
}

#[test]
fn identifier_owners_compare_by_exact_value_and_preserve_selected_owner() -> Result<(), ReaderError>
{
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let query_namespace = Namespace::new("synthetic.namespace")?;
    let composed = ElementIdentifier::new("é")?;
    let query_composed = ElementIdentifier::new("é")?;
    let decomposed = ElementIdentifier::new("e\u{301}")?;
    let elements = [RequestedElement::new(
        &composed,
        RetentionIntent::TransactionOnly,
    )];
    let groups = [RequestedNamespace::new(&namespace, &elements)?];
    let request = DisclosureRequest::new(&doc, &groups)?;
    let found = request
        .requested_element(&query_namespace, &query_composed)
        .ok_or(RequestErrorReason::EmptyElements)?;
    assert!(core::ptr::eq(found.identifier(), &composed));
    assert!(!core::ptr::eq(found.identifier(), &query_composed));
    assert!(
        request
            .requested_element(&query_namespace, &decomposed)
            .is_none()
    );
    Ok(())
}

#[test]
fn lookup_borrow_can_outlive_a_view_while_original_owners_remain_alive() -> Result<(), ReaderError>
{
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [RequestedNamespace::new(&namespace, &elements)?];
    let found = {
        let request = DisclosureRequest::new(&doc, &groups)?;
        request
            .requested_element(&namespace, &id)
            .ok_or(RequestErrorReason::EmptyElements)?
    };
    assert!(core::ptr::eq(found, &elements[0]));
    Ok(())
}

#[test]
fn plan_lookup_uses_request_index_even_when_document_types_match() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let absent = ElementIdentifier::new("synthetic.absent")?;
    let first = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let second = [RequestedElement::new(&id, RetentionIntent::IntendToRetain)];
    let first_group = [RequestedNamespace::new(&namespace, &first)?];
    let second_group = [RequestedNamespace::new(&namespace, &second)?];
    let documents = [
        DisclosureRequest::new(&doc, &first_group)?,
        DisclosureRequest::new(&doc, &second_group)?,
    ];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Iso2021, &documents, None)?;
    let zero = plan
        .requested_element(DocumentRequestId::new(0), &namespace, &id)?
        .ok_or(RequestErrorReason::EmptyElements)?;
    let one = plan
        .requested_element(DocumentRequestId::new(1), &namespace, &id)?
        .ok_or(RequestErrorReason::EmptyElements)?;
    assert!(core::ptr::eq(zero, &first[0]));
    assert!(core::ptr::eq(one, &second[0]));
    assert_eq!(zero.retention(), RetentionIntent::TransactionOnly);
    assert_eq!(one.retention(), RetentionIntent::IntendToRetain);
    assert!(
        plan.requested_element(DocumentRequestId::new(0), &namespace, &absent)?
            .is_none()
    );
    for invalid in [2, 4_294_967_296, u64::MAX] {
        // Even a missing field does not hide an invalid document reference.
        assert_eq!(
            plan.requested_element(DocumentRequestId::new(invalid), &namespace, &absent)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::RequestPlan(
                RequestPlanErrorReason::DocumentReferenceOutOfRange
            ))
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn lookup_agrees_with_independent_map_and_explicit_retention(input in proptest::collection::vec((0_u8..32, any::<bool>()), 1..17), query in 0_u8..40) {
        let expected: BTreeMap<u8, bool> = input.into_iter().collect();
        let doc = DocumentType::new("synthetic.document")?;
        let namespace = Namespace::new("synthetic.namespace")?;
        let names: Vec<ElementIdentifier> = expected.keys().map(|key| ElementIdentifier::new(&format!("synthetic_{key}"))).collect::<Result<_, _>>()?;
        let elements: Vec<RequestedElement<'_>> = names.iter().zip(expected.values()).map(|(name, retain)| RequestedElement::new(name, if *retain { RetentionIntent::IntendToRetain } else { RetentionIntent::TransactionOnly })).collect();
        let groups = [RequestedNamespace::new(&namespace, &elements)?];
        let request = DisclosureRequest::new(&doc, &groups)?;
        let query_id = ElementIdentifier::new(&format!("synthetic_{query}"))?;
        let expected = expected.get(&query).copied();
        let actual = request.requested_element(&namespace, &query_id).map(|element| element.retention().intends_to_retain());
        prop_assert_eq!(actual, expected);
    }
}
