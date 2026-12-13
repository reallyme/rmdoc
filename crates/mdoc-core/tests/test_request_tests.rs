// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disclosure-selection semantics, local work budgets and protected borrow regressions.

use mdoc_core::{
    DisclosureRequest, DocumentType, ElementIdentifier, ErrorReason, MAX_REQUEST_ELEMENTS,
    MAX_REQUEST_ELEMENTS_PER_NAMESPACE, MAX_REQUEST_NAMESPACES, Namespace, ReaderError,
    RequestErrorReason, RequestedElement, RequestedNamespace, RetentionIntent,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::{assert_impl_all, assert_not_impl_any};

assert_impl_all!(DisclosureRequest<'static>: Send, Sync);
assert_not_impl_any!(DisclosureRequest<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(RequestedNamespace<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(RequestedElement<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(RetentionIntent: Default);

fn failure<T>(result: Result<T, ReaderError>) -> Option<ErrorReason> {
    result.err().map(ReaderError::reason)
}

fn identifiers(count: usize) -> Result<Vec<ElementIdentifier>, ReaderError> {
    (0..count)
        .map(|index| ElementIdentifier::new(&format!("synthetic_{index}")))
        .collect()
}

fn requests(names: &[ElementIdentifier]) -> Vec<RequestedElement<'_>> {
    names
        .iter()
        .map(|name| RequestedElement::new(name, RetentionIntent::TransactionOnly))
        .collect()
}

#[test]
fn exact_borrowed_document_namespaces_elements_and_retention_are_preserved()
-> Result<(), ReaderError> {
    let doc = DocumentType::new("org.iso.18013.5.1.mDL")?;
    let iso = Namespace::new("org.iso.18013.5.1")?;
    let aamva = Namespace::new("org.iso.18013.5.1.aamva")?;
    let age = ElementIdentifier::new("age_over_21")?;
    let name = ElementIdentifier::new("family_name")?;
    let compliance = ElementIdentifier::new("DHS_compliance")?;
    let iso_elements = [
        RequestedElement::new(&age, RetentionIntent::TransactionOnly),
        RequestedElement::new(&name, RetentionIntent::IntendToRetain),
    ];
    let aamva_elements = [RequestedElement::new(
        &compliance,
        RetentionIntent::TransactionOnly,
    )];
    let namespaces = [
        RequestedNamespace::new(&aamva, &aamva_elements)?,
        RequestedNamespace::new(&iso, &iso_elements)?,
    ];
    let selection = DisclosureRequest::new(&doc, &namespaces)?;
    assert!(core::ptr::eq(selection.document_type(), &doc));
    assert_eq!(selection.namespaces().as_ptr(), namespaces.as_ptr());
    assert!(core::ptr::eq(selection.namespaces()[0].namespace(), &aamva));
    assert_eq!(
        selection.namespaces()[1].elements().as_ptr(),
        iso_elements.as_ptr()
    );
    assert!(core::ptr::eq(
        selection.namespaces()[1].elements()[0].identifier(),
        &age
    ));
    assert_eq!(selection.element_count(), 3);
    assert!(
        !selection.namespaces()[1].elements()[0]
            .retention()
            .intends_to_retain()
    );
    assert!(
        selection.namespaces()[1].elements()[1]
            .retention()
            .intends_to_retain()
    );
    // Selecting a compliance attribute does not interpret it or accept a credential.
    assert_eq!(
        selection.namespaces()[0].elements()[0]
            .identifier()
            .as_str(),
        "DHS_compliance"
    );
    Ok(())
}

#[test]
fn empty_namespace_and_element_sets_have_distinct_reasons() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    assert_eq!(
        failure(DisclosureRequest::new(&doc, &[])),
        Some(ErrorReason::Request(RequestErrorReason::EmptyNamespaces))
    );
    assert_eq!(
        failure(RequestedNamespace::new(&namespace, &[])),
        Some(ErrorReason::Request(RequestErrorReason::EmptyElements))
    );
    Ok(())
}

#[test]
fn duplicate_elements_are_rejected_even_with_different_owners_and_retention()
-> Result<(), ReaderError> {
    let namespace = Namespace::new("synthetic.namespace")?;
    let first = ElementIdentifier::new("same")?;
    let second = ElementIdentifier::new("same")?;
    let elements = [
        RequestedElement::new(&first, RetentionIntent::TransactionOnly),
        RequestedElement::new(&second, RetentionIntent::IntendToRetain),
    ];
    assert_eq!(
        failure(RequestedNamespace::new(&namespace, &elements)),
        Some(ErrorReason::Request(RequestErrorReason::DuplicateElement))
    );
    Ok(())
}

#[test]
fn duplicate_namespaces_are_rejected_instead_of_merged_or_overwritten() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let first = Namespace::new("same.namespace")?;
    let second = Namespace::new("same.namespace")?;
    let names = identifiers(2)?;
    let first_element = [RequestedElement::new(
        &names[0],
        RetentionIntent::TransactionOnly,
    )];
    let second_element = [RequestedElement::new(
        &names[1],
        RetentionIntent::IntendToRetain,
    )];
    let namespaces = [
        RequestedNamespace::new(&first, &first_element)?,
        RequestedNamespace::new(&second, &second_element)?,
    ];
    assert_eq!(
        failure(DisclosureRequest::new(&doc, &namespaces)),
        Some(ErrorReason::Request(RequestErrorReason::DuplicateNamespace))
    );
    Ok(())
}

#[test]
fn same_element_name_in_distinct_namespaces_is_valid_without_profile_inference()
-> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.other-document")?;
    let namespaces = [
        Namespace::new("synthetic.first")?,
        Namespace::new("synthetic.second")?,
    ];
    let id = ElementIdentifier::new("unknown_element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [
        RequestedNamespace::new(&namespaces[1], &elements)?,
        RequestedNamespace::new(&namespaces[0], &elements)?,
    ];
    let selection = DisclosureRequest::new(&doc, &groups)?;
    assert_eq!(selection.element_count(), 2);
    assert_eq!(
        selection.namespaces()[0].namespace().as_str(),
        "synthetic.second"
    );
    Ok(())
}

#[test]
fn exact_utf8_and_case_are_never_normalized_for_duplicate_checks() -> Result<(), ReaderError> {
    let namespace = Namespace::new("synthetic.namespace")?;
    let names = [
        ElementIdentifier::new("é")?,
        ElementIdentifier::new("e\u{301}")?,
        ElementIdentifier::new("Field")?,
        ElementIdentifier::new("field")?,
    ];
    let elements = requests(&names);
    let group = RequestedNamespace::new(&namespace, &elements)?;
    assert_eq!(group.elements().len(), 4);
    for (value, original) in group.elements().iter().zip(&names) {
        assert_eq!(
            value.identifier().as_str().as_bytes(),
            original.as_str().as_bytes()
        );
    }
    Ok(())
}

#[test]
fn per_namespace_limit_accepts_exact_and_rejects_over_before_duplicate_work()
-> Result<(), ReaderError> {
    let namespace = Namespace::new("synthetic.namespace")?;
    let over = MAX_REQUEST_ELEMENTS_PER_NAMESPACE
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let names = identifiers(over)?;
    let elements = requests(&names);
    RequestedNamespace::new(&namespace, &elements[..MAX_REQUEST_ELEMENTS_PER_NAMESPACE])?;
    assert_eq!(
        failure(RequestedNamespace::new(&namespace, &elements)),
        Some(ErrorReason::Request(RequestErrorReason::TooManyElements))
    );
    Ok(())
}

#[test]
fn namespace_limit_accepts_exact_and_rejects_over() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let name = ElementIdentifier::new("synthetic")?;
    let elements = [RequestedElement::new(
        &name,
        RetentionIntent::TransactionOnly,
    )];
    let over = MAX_REQUEST_NAMESPACES
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let names: Vec<Namespace> = (0..over)
        .map(|index| Namespace::new(&format!("synthetic.namespace_{index}")))
        .collect::<Result<_, _>>()?;
    let groups: Vec<RequestedNamespace<'_>> = names
        .iter()
        .map(|name| RequestedNamespace::new(name, &elements))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        DisclosureRequest::new(&doc, &groups[..MAX_REQUEST_NAMESPACES])?.element_count(),
        MAX_REQUEST_NAMESPACES
    );
    assert_eq!(
        failure(DisclosureRequest::new(&doc, &groups)),
        Some(ErrorReason::Request(RequestErrorReason::TooManyNamespaces))
    );
    Ok(())
}

#[test]
fn aggregate_limit_is_separate_from_each_namespace_limit() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let names = identifiers(MAX_REQUEST_ELEMENTS_PER_NAMESPACE)?;
    let elements = requests(&names);
    let namespaces: Vec<Namespace> = (0..5)
        .map(|index| Namespace::new(&format!("synthetic.namespace_{index}")))
        .collect::<Result<_, _>>()?;
    let mut groups: Vec<RequestedNamespace<'_>> = namespaces
        .iter()
        .take(4)
        .map(|name| RequestedNamespace::new(name, &elements))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        DisclosureRequest::new(&doc, &groups)?.element_count(),
        MAX_REQUEST_ELEMENTS
    );
    groups.push(RequestedNamespace::new(&namespaces[4], &elements[..1])?);
    assert_eq!(
        failure(DisclosureRequest::new(&doc, &groups)),
        Some(ErrorReason::Request(
            RequestErrorReason::TooManyTotalElements
        ))
    );
    Ok(())
}

#[test]
fn diagnostics_reveal_no_names_counts_or_retention_flags() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.private-document")?;
    let namespace = Namespace::new("synthetic.private-namespace")?;
    let name = ElementIdentifier::new("synthetic.private-element")?;
    let elements = [RequestedElement::new(
        &name,
        RetentionIntent::IntendToRetain,
    )];
    let groups = [RequestedNamespace::new(&namespace, &elements)?];
    let selection = DisclosureRequest::new(&doc, &groups)?;
    assert_eq!(format!("{:?}", elements[0]), "RequestedElement(REDACTED)");
    assert_eq!(format!("{:?}", groups[0]), "RequestedNamespace(REDACTED)");
    assert_eq!(format!("{selection:?}"), "DisclosureRequest(REDACTED)");
    Ok(())
}

#[test]
fn request_errors_are_fixed_stack_values_without_identifiers() {
    for (reason, message) in [
        (
            RequestErrorReason::EmptyNamespaces,
            "empty reader request namespace set",
        ),
        (
            RequestErrorReason::TooManyNamespaces,
            "reader request namespace limit exceeded",
        ),
        (
            RequestErrorReason::EmptyElements,
            "empty reader request element set",
        ),
        (
            RequestErrorReason::TooManyElements,
            "reader request namespace element limit exceeded",
        ),
        (
            RequestErrorReason::TooManyTotalElements,
            "reader request aggregate element limit exceeded",
        ),
        (
            RequestErrorReason::DuplicateNamespace,
            "duplicate reader request namespace",
        ),
        (
            RequestErrorReason::DuplicateElement,
            "duplicate reader request element",
        ),
    ] {
        let error = ReaderError::from(reason);
        assert_eq!(error.reason(), ErrorReason::Request(reason));
        assert_eq!(
            error.to_string(),
            format!("reader request failed: {message}")
        );
    }
    assert_eq!(
        core::mem::size_of::<ReaderError>(),
        core::mem::size_of::<ErrorReason>()
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn element_validation_agrees_with_independent_set_and_retention_order(
        input in proptest::collection::vec((0_u8..80, any::<bool>()), 0..67),
    ) {
        let namespace = Namespace::new("synthetic.namespace")?;
        let names: Vec<ElementIdentifier> = input.iter().map(|(number, _)| ElementIdentifier::new(&format!("synthetic_{number}"))).collect::<Result<_, _>>()?;
        let elements: Vec<RequestedElement<'_>> = names.iter().zip(&input).map(|(name, (_, flag))| RequestedElement::new(name,
            if *flag { RetentionIntent::IntendToRetain } else { RetentionIntent::TransactionOnly })).collect();
        let distinct: std::collections::BTreeSet<u8> = input.iter().map(|(number, _)| *number).collect();
        let expected = if input.is_empty() { Some(RequestErrorReason::EmptyElements) }
            else if input.len() > MAX_REQUEST_ELEMENTS_PER_NAMESPACE { Some(RequestErrorReason::TooManyElements) }
            else if distinct.len() != input.len() { Some(RequestErrorReason::DuplicateElement) } else { None };
        let result = RequestedNamespace::new(&namespace, &elements);
        prop_assert_eq!(result.as_ref().err().map(|error| error.reason()), expected.map(ErrorReason::Request));
        if let Ok(group) = result {
            for (actual, (_, original)) in group.elements().iter().zip(&input) {
                prop_assert_eq!(actual.retention().intends_to_retain(), *original);
            }
        }
    }
}
