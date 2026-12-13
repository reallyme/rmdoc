// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordered request batching, explicit profile versions and engagement boundaries.

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentSet, DocumentType,
    ElementIdentifier, ErrorReason, MAX_REQUEST_PLAN_DOCUMENTS, MAX_REQUEST_PLAN_ELEMENTS,
    Namespace, ProtocolVersion, ReaderError, RequestPlanErrorReason, RequestPlanProfile,
    RequestUseCase, RequestedElement, RequestedNamespace, RetentionIntent, StandardPurposeHint,
    UseCaseRequirement, VersionErrorReason,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::{assert_impl_all, assert_not_impl_any};

assert_impl_all!(DeviceRequestPlan<'static>: Send, Sync);
assert_not_impl_any!(DeviceRequestPlan<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(RequestPlanProfile: Default);

fn reason<T>(result: Result<T, ReaderError>) -> Option<ErrorReason> {
    result.err().map(ReaderError::reason)
}
fn failure(value: RequestPlanErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::RequestPlan(value))
}

fn selections<'a>(
    doc: &'a DocumentType,
    namespaces: &'a [RequestedNamespace<'a>],
    count: usize,
) -> Result<Vec<DisclosureRequest<'a>>, ReaderError> {
    (0..count)
        .map(|_| DisclosureRequest::new(doc, namespaces))
        .collect()
}

#[test]
fn both_common_profiles_preserve_distinct_same_type_requests_and_order() -> Result<(), ReaderError>
{
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let first = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let second = [RequestedElement::new(&id, RetentionIntent::IntendToRetain)];
    let first_namespaces = [RequestedNamespace::new(&namespace, &first)?];
    let second_namespaces = [RequestedNamespace::new(&namespace, &second)?];
    let documents = [
        DisclosureRequest::new(&doc, &first_namespaces)?,
        DisclosureRequest::new(&doc, &second_namespaces)?,
    ];
    for profile in [
        RequestPlanProfile::Iso2021,
        RequestPlanProfile::Edition2Draft,
    ] {
        let plan = DeviceRequestPlan::new(profile, &documents, None)?;
        assert_eq!(plan.profile(), profile);
        assert_eq!(plan.wire_version(), "1.0");
        assert!(plan.use_cases().is_none());
        assert_eq!(plan.documents().as_ptr(), documents.as_ptr());
        assert_eq!(plan.element_count(), 2);
        assert_eq!(plan.reference_count(), 0);
        assert!(core::ptr::eq(
            plan.document(DocumentRequestId::new(1))?,
            &documents[1]
        ));
        assert!(
            !plan.documents()[0].namespaces()[0].elements()[0]
                .retention()
                .intends_to_retain()
        );
        assert!(
            plan.documents()[1].namespaces()[0].elements()[0]
                .retention()
                .intends_to_retain()
        );
    }
    Ok(())
}

#[test]
fn draft_use_case_information_selects_version_1_1_and_exact_bound_arrays() -> Result<(), ReaderError>
{
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = selections(&doc, &namespaces, 2)?;
    let both = [DocumentRequestId::new(1), DocumentRequestId::new(0)];
    let alternative = [DocumentRequestId::new(1)];
    let sets = [DocumentSet::new(&both)?, DocumentSet::new(&alternative)?];
    let cases = [RequestUseCase::new(
        UseCaseRequirement::Mandatory,
        &sets,
        Some(StandardPurposeHint::AgeVerification),
    )?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, Some(&cases))?;
    assert_eq!(plan.wire_version(), "1.1");
    assert_eq!(plan.reference_count(), 3);
    let bound = plan
        .use_cases()
        .ok_or(RequestPlanErrorReason::EmptyUseCases)?;
    assert_eq!(bound.as_ptr(), cases.as_ptr());
    assert_eq!(bound[0].document_sets().as_ptr(), sets.as_ptr());
    assert_eq!(
        bound[0].document_sets()[0].request_ids().as_ptr(),
        both.as_ptr()
    );
    assert!(bound[0].requirement().is_mandatory());
    assert_eq!(
        bound[0].purpose_hint(),
        Some(StandardPurposeHint::AgeVerification)
    );
    Ok(())
}

#[test]
fn draft_features_are_never_silently_enabled_in_2021() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = selections(&doc, &namespaces, 1)?;
    let ids = [DocumentRequestId::new(0)];
    let sets = [DocumentSet::new(&ids)?];
    let cases = [RequestUseCase::new(
        UseCaseRequirement::Optional,
        &sets,
        None,
    )?];
    assert_eq!(
        reason(DeviceRequestPlan::new(
            RequestPlanProfile::Iso2021,
            &documents,
            Some(&cases)
        )),
        failure(RequestPlanErrorReason::DraftFeatureNotAllowed)
    );
    assert_eq!(
        reason(DeviceRequestPlan::new(
            RequestPlanProfile::Iso2021,
            &documents,
            Some(&[])
        )),
        failure(RequestPlanErrorReason::DraftFeatureNotAllowed)
    );
    assert_eq!(
        reason(DeviceRequestPlan::new(
            RequestPlanProfile::Edition2Draft,
            &documents,
            Some(&[])
        )),
        failure(RequestPlanErrorReason::EmptyUseCases)
    );
    Ok(())
}

#[test]
fn engagement_ceiling_compares_major_numbers_without_minor_feature_inference()
-> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = selections(&doc, &namespaces, 1)?;
    let ids = [DocumentRequestId::new(0)];
    let sets = [DocumentSet::new(&ids)?];
    let cases = [RequestUseCase::new(
        UseCaseRequirement::Mandatory,
        &sets,
        None,
    )?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, Some(&cases))?;
    for text in ["1.0", "1.1", "1.999999999999999999999999", "2.0"] {
        plan.ensure_engagement_major_ceiling(ProtocolVersion::parse(text)?)?;
    }
    assert_eq!(
        reason(plan.ensure_engagement_major_ceiling(ProtocolVersion::parse("0.999")?)),
        Some(ErrorReason::Version(
            VersionErrorReason::MajorExceedsContext
        ))
    );
    // A ceiling is only one relationship; it never accepts an unknown engagement major.
    assert_eq!(
        reason(ProtocolVersion::parse("2.0")?.ensure_supported_major()),
        Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor))
    );
    Ok(())
}

#[test]
fn document_array_and_lookup_limits_have_fixed_reasons() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
    let count = MAX_REQUEST_PLAN_DOCUMENTS
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let documents = selections(&doc, &namespaces, count)?;
    assert_eq!(
        reason(DeviceRequestPlan::new(
            RequestPlanProfile::Iso2021,
            &[],
            None
        )),
        failure(RequestPlanErrorReason::EmptyDocuments)
    );
    assert_eq!(
        reason(DeviceRequestPlan::new(
            RequestPlanProfile::Iso2021,
            &documents,
            None
        )),
        failure(RequestPlanErrorReason::TooManyDocuments)
    );
    let plan = DeviceRequestPlan::new(
        RequestPlanProfile::Iso2021,
        &documents[..MAX_REQUEST_PLAN_DOCUMENTS],
        None,
    )?;
    plan.document(DocumentRequestId::new(15))?;
    for value in [16, 17, 4_294_967_296, u64::MAX] {
        assert_eq!(
            reason(plan.document(DocumentRequestId::new(value))),
            failure(RequestPlanErrorReason::DocumentReferenceOutOfRange)
        );
    }
    Ok(())
}

#[test]
fn aggregate_selected_element_budget_accepts_1024_and_rejects_1025() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let names: Vec<Namespace> = (0..4)
        .map(|i| Namespace::new(&format!("synthetic.namespace_{i}")))
        .collect::<Result<_, _>>()?;
    let ids: Vec<ElementIdentifier> = (0..64)
        .map(|i| ElementIdentifier::new(&format!("synthetic.element_{i}")))
        .collect::<Result<_, _>>()?;
    let elements: Vec<RequestedElement<'_>> = ids
        .iter()
        .map(|id| RequestedElement::new(id, RetentionIntent::TransactionOnly))
        .collect();
    let namespaces: Vec<RequestedNamespace<'_>> = names
        .iter()
        .map(|name| RequestedNamespace::new(name, &elements))
        .collect::<Result<_, _>>()?;
    let small = [RequestedNamespace::new(&names[0], &elements[..1])?];
    let mut documents = selections(&doc, &namespaces, 4)?;
    assert_eq!(
        DeviceRequestPlan::new(RequestPlanProfile::Iso2021, &documents, None)?.element_count(),
        MAX_REQUEST_PLAN_ELEMENTS
    );
    documents.push(DisclosureRequest::new(&doc, &small)?);
    assert_eq!(
        reason(DeviceRequestPlan::new(
            RequestPlanProfile::Iso2021,
            &documents,
            None
        )),
        failure(RequestPlanErrorReason::TooManyTotalElements)
    );
    Ok(())
}

#[test]
fn plan_diagnostics_never_print_selections_or_counts() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.private-document")?;
    let namespace = Namespace::new("synthetic.private-namespace")?;
    let id = ElementIdentifier::new("synthetic.private-element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::IntendToRetain)];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = selections(&doc, &namespaces, 1)?;
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Iso2021, &documents, None)?;
    assert_eq!(format!("{plan:?}"), "DeviceRequestPlan(REDACTED)");
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn wire_index_lookup_agrees_with_independent_numeric_bounds(count in 1_usize..17, index in any::<u64>(), nearby in 0_u8..24) {
        let doc = DocumentType::new("synthetic.document")?;
        let namespace = Namespace::new("synthetic.namespace")?;
        let id = ElementIdentifier::new("synthetic.element")?;
        let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
        let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
        let documents = selections(&doc, &namespaces, count)?;
        let plan = DeviceRequestPlan::new(RequestPlanProfile::Iso2021, &documents, None)?;
        let bound = u64::try_from(count).map_err(|_| ErrorReason::LengthOverflow)?;
        for index in [index, u64::from(nearby)] {
            prop_assert_eq!(plan.document(DocumentRequestId::new(index)).is_ok(), index < bound);
        }
    }
}
