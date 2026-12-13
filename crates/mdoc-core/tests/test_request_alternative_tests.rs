// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Draft alternative structure, index binding, purpose hints and bounded graph work.

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentSet, DocumentType,
    ElementIdentifier, ErrorReason, MAX_DOCUMENT_SET_REFERENCES, MAX_REQUEST_PLAN_REFERENCES,
    MAX_REQUEST_PLAN_USE_CASES, MAX_USE_CASE_DOCUMENT_SETS, Namespace, ReaderError,
    RequestPlanErrorReason, RequestPlanProfile, RequestUseCase, RequestedElement,
    RequestedNamespace, RetentionIntent, StandardPurposeHint, UseCaseRequirement,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};

assert_impl_all!(DocumentRequestId: Clone, Copy, Send, Sync);
assert_not_impl_any!(DocumentSet<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(RequestUseCase<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(UseCaseRequirement: Default);
assert_not_impl_any!(StandardPurposeHint: Default);

fn reason<T>(result: Result<T, ReaderError>) -> Option<ErrorReason> {
    result.err().map(ReaderError::reason)
}
fn failure(value: RequestPlanErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::RequestPlan(value))
}

#[test]
fn document_sets_preserve_unbound_order_and_reject_local_repeated_membership()
-> Result<(), ReaderError> {
    let ids = [
        DocumentRequestId::new(2),
        DocumentRequestId::new(0),
        DocumentRequestId::new(1),
    ];
    let set = DocumentSet::new(&ids)?;
    assert_eq!(set.request_ids(), ids);
    assert_eq!(set.request_ids().as_ptr(), ids.as_ptr());
    assert_eq!(
        reason(DocumentSet::new(&[])),
        failure(RequestPlanErrorReason::EmptyDocumentSet)
    );
    assert_eq!(
        reason(DocumentSet::new(&[
            DocumentRequestId::new(0),
            DocumentRequestId::new(0)
        ])),
        failure(RequestPlanErrorReason::DuplicateDocumentReference)
    );
    let unbound = [DocumentRequestId::new(u64::MAX)];
    assert_eq!(
        DocumentSet::new(&unbound)?.request_ids()[0].value(),
        u64::MAX
    );
    Ok(())
}

#[test]
fn per_set_reference_limit_accepts_exact_and_rejects_over() -> Result<(), ReaderError> {
    let count = MAX_DOCUMENT_SET_REFERENCES
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let ids: Vec<DocumentRequestId> = (0..count)
        .map(|i| {
            u64::try_from(i)
                .map(DocumentRequestId::new)
                .map_err(|_| ReaderError::from(ErrorReason::LengthOverflow))
        })
        .collect::<Result<_, _>>()?;
    DocumentSet::new(&ids[..MAX_DOCUMENT_SET_REFERENCES])?;
    assert_eq!(
        reason(DocumentSet::new(&ids)),
        failure(RequestPlanErrorReason::TooManyDocumentReferences)
    );
    Ok(())
}

#[test]
fn alternative_count_is_bounded_without_global_deduplication() -> Result<(), ReaderError> {
    let ids = [DocumentRequestId::new(0)];
    let count = MAX_USE_CASE_DOCUMENT_SETS
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let sets: Vec<DocumentSet<'_>> = (0..count)
        .map(|_| DocumentSet::new(&ids))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        reason(RequestUseCase::new(
            UseCaseRequirement::Mandatory,
            &[],
            None
        )),
        failure(RequestPlanErrorReason::EmptyDocumentSets)
    );
    let case = RequestUseCase::new(
        UseCaseRequirement::Optional,
        &sets[..MAX_USE_CASE_DOCUMENT_SETS],
        None,
    )?;
    assert!(!case.requirement().is_mandatory());
    assert!(case.purpose_hint().is_none());
    assert_eq!(case.document_sets().len(), MAX_USE_CASE_DOCUMENT_SETS);
    assert_eq!(
        reason(RequestUseCase::new(
            UseCaseRequirement::Mandatory,
            &sets,
            None
        )),
        failure(RequestPlanErrorReason::TooManyDocumentSets)
    );
    Ok(())
}

#[test]
fn standard_purpose_codes_and_controller_are_exact() {
    for (purpose, code) in [
        (StandardPurposeHint::IdentityVerification, 1),
        (StandardPurposeHint::DrivingPrivilegeVerification, 2),
        (StandardPurposeHint::AgeVerification, 3),
    ] {
        assert_eq!(purpose.code(), code);
        assert_eq!(purpose.controller(), "org.iso.jtc1.sc17");
    }
    assert!(UseCaseRequirement::Mandatory.is_mandatory());
    assert!(!UseCaseRequirement::Optional.is_mandatory());
}

#[test]
fn every_reference_is_bound_and_full_u64_out_of_range_values_are_rejected()
-> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = [
        DisclosureRequest::new(&doc, &namespaces)?,
        DisclosureRequest::new(&doc, &namespaces)?,
    ];
    let valid = [DocumentRequestId::new(0)];
    for invalid in [2, 4_294_967_296, u64::MAX] {
        let ids = [DocumentRequestId::new(invalid)];
        let sets = [DocumentSet::new(&valid)?, DocumentSet::new(&ids)?];
        let cases = [RequestUseCase::new(
            UseCaseRequirement::Mandatory,
            &sets,
            None,
        )?];
        assert_eq!(
            reason(DeviceRequestPlan::new(
                RequestPlanProfile::Edition2Draft,
                &documents,
                Some(&cases)
            )),
            failure(RequestPlanErrorReason::DocumentReferenceOutOfRange)
        );
    }
    Ok(())
}

#[test]
fn use_case_and_total_reference_limits_are_independent() -> Result<(), ReaderError> {
    let doc = DocumentType::new("synthetic.document")?;
    let namespace = Namespace::new("synthetic.namespace")?;
    let id = ElementIdentifier::new("synthetic.element")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
    let documents: Vec<DisclosureRequest<'_>> = (0..16)
        .map(|_| DisclosureRequest::new(&doc, &namespaces))
        .collect::<Result<_, _>>()?;
    let one = [DocumentRequestId::new(0)];
    let one_set = [DocumentSet::new(&one)?];
    let over = MAX_REQUEST_PLAN_USE_CASES
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let cases: Vec<RequestUseCase<'_>> = (0..over)
        .map(|_| RequestUseCase::new(UseCaseRequirement::Optional, &one_set, None))
        .collect::<Result<_, _>>()?;
    DeviceRequestPlan::new(
        RequestPlanProfile::Edition2Draft,
        &documents,
        Some(&cases[..MAX_REQUEST_PLAN_USE_CASES]),
    )?;
    assert_eq!(
        reason(DeviceRequestPlan::new(
            RequestPlanProfile::Edition2Draft,
            &documents,
            Some(&cases)
        )),
        failure(RequestPlanErrorReason::TooManyUseCases)
    );
    let all: Vec<DocumentRequestId> = (0_u64..16).map(DocumentRequestId::new).collect();
    let two_sets = [DocumentSet::new(&all)?, DocumentSet::new(&all)?];
    let mut cases: Vec<RequestUseCase<'_>> = (0..8)
        .map(|_| {
            RequestUseCase::new(
                UseCaseRequirement::Mandatory,
                &two_sets,
                Some(StandardPurposeHint::DrivingPrivilegeVerification),
            )
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(
        DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, Some(&cases))?
            .reference_count(),
        MAX_REQUEST_PLAN_REFERENCES
    );
    cases.push(RequestUseCase::new(
        UseCaseRequirement::Optional,
        &one_set,
        None,
    )?);
    assert_eq!(
        reason(DeviceRequestPlan::new(
            RequestPlanProfile::Edition2Draft,
            &documents,
            Some(&cases)
        )),
        failure(RequestPlanErrorReason::TooManyTotalReferences)
    );
    Ok(())
}

#[test]
fn nested_diagnostics_are_redacted() -> Result<(), ReaderError> {
    let ids = [DocumentRequestId::new(u64::MAX)];
    let sets = [DocumentSet::new(&ids)?];
    let case = RequestUseCase::new(
        UseCaseRequirement::Mandatory,
        &sets,
        Some(StandardPurposeHint::AgeVerification),
    )?;
    assert_eq!(format!("{:?}", ids[0]), "DocumentRequestId(REDACTED)");
    assert_eq!(format!("{:?}", sets[0]), "DocumentSet(REDACTED)");
    assert_eq!(format!("{case:?}"), "RequestUseCase(REDACTED)");
    Ok(())
}

#[test]
fn plan_failure_reasons_are_fixed_stack_values() {
    for (reason, message) in [
        (
            RequestPlanErrorReason::EmptyDocuments,
            "empty reader document request array",
        ),
        (
            RequestPlanErrorReason::TooManyDocuments,
            "reader document request limit exceeded",
        ),
        (
            RequestPlanErrorReason::TooManyTotalElements,
            "reader request plan element limit exceeded",
        ),
        (
            RequestPlanErrorReason::DraftFeatureNotAllowed,
            "draft reader request feature denied by profile",
        ),
        (
            RequestPlanErrorReason::EmptyUseCases,
            "empty reader request use case array",
        ),
        (
            RequestPlanErrorReason::TooManyUseCases,
            "reader request use case limit exceeded",
        ),
        (
            RequestPlanErrorReason::EmptyDocumentSets,
            "empty reader request document alternatives",
        ),
        (
            RequestPlanErrorReason::TooManyDocumentSets,
            "reader request document alternative limit exceeded",
        ),
        (
            RequestPlanErrorReason::EmptyDocumentSet,
            "empty reader request document set",
        ),
        (
            RequestPlanErrorReason::TooManyDocumentReferences,
            "reader request document set limit exceeded",
        ),
        (
            RequestPlanErrorReason::DuplicateDocumentReference,
            "duplicate reader request document reference",
        ),
        (
            RequestPlanErrorReason::DocumentReferenceOutOfRange,
            "reader request document reference out of range",
        ),
        (
            RequestPlanErrorReason::TooManyTotalReferences,
            "reader request plan reference limit exceeded",
        ),
    ] {
        let error = ReaderError::from(reason);
        assert_eq!(error.reason(), ErrorReason::RequestPlan(reason));
        assert_eq!(
            error.to_string(),
            format!("reader request plan failed: {message}")
        );
    }
    assert_eq!(
        core::mem::size_of::<ReaderError>(),
        core::mem::size_of::<ErrorReason>()
    );
}
