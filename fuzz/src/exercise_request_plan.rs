// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentSet, DocumentType,
    ElementIdentifier, ErrorReason, MAX_DOCUMENT_SET_REFERENCES, MAX_REQUEST_PLAN_DOCUMENTS,
    Namespace, ProtocolVersion, ReaderError, RequestPlanErrorReason, RequestPlanProfile,
    RequestUseCase, RequestedElement, RequestedNamespace, RetentionIntent, StandardPurposeHint,
    UseCaseRequirement, VersionErrorReason,
};

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

const INDEX_BYTES: usize = 8;

fn check(
    result: Result<DeviceRequestPlan<'_>, ReaderError>,
    expected: Option<RequestPlanErrorReason>,
    document_count: usize,
    reference_count: usize,
    has_info: bool,
) -> Result<(), InvariantError> {
    if result.as_ref().err().map(|error| error.reason()) != expected.map(ErrorReason::RequestPlan) {
        return Err(InvariantReason::RejectionReason.into());
    }
    if let Ok(plan) = result {
        crate::exercise_request_encoding::check_encoded_plan(&plan)?;
        if plan.documents().len() != document_count
            || plan.element_count() != document_count
            || plan.reference_count() != reference_count
            || plan.use_cases().is_some() != has_info
            || plan.wire_version() != if has_info { "1.1" } else { "1.0" }
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let namespace =
            Namespace::new("synthetic.namespace").map_err(|_| InvariantReason::InvalidSchema)?;
        let element = ElementIdentifier::new("synthetic.element")
            .map_err(|_| InvariantReason::InvalidSchema)?;
        let absent = ElementIdentifier::new("synthetic.absent")
            .map_err(|_| InvariantReason::InvalidSchema)?;
        for (index, document) in plan.documents().iter().enumerate() {
            let id = DocumentRequestId::new(
                u64::try_from(index).map_err(|_| InvariantReason::InvalidSchema)?,
            );
            let expected = document
                .requested_element(&namespace, &element)
                .ok_or(InvariantReason::BytePreservation)?;
            let found = plan
                .requested_element(id, &namespace, &element)
                .map_err(|_| InvariantReason::RejectionReason)?
                .ok_or(InvariantReason::BytePreservation)?;
            if !core::ptr::eq(expected, found)
                || plan
                    .requested_element(id, &namespace, &absent)
                    .map_err(|_| InvariantReason::RejectionReason)?
                    .is_some()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
        if plan
            .requested_element(DocumentRequestId::new(u64::MAX), &namespace, &absent)
            .err()
            .map(ReaderError::reason)
            != Some(ErrorReason::RequestPlan(
                RequestPlanErrorReason::DocumentReferenceOutOfRange,
            ))
        {
            return Err(InvariantReason::RejectionReason.into());
        }
        for context in ["1.0", "1.9999999999999999999"] {
            let context =
                ProtocolVersion::parse(context).map_err(|_| InvariantReason::InvalidSchema)?;
            if plan.ensure_engagement_major_ceiling(context).is_err() {
                return Err(InvariantReason::VersionBoundary.into());
            }
        }
        let old = ProtocolVersion::parse("0.999").map_err(|_| InvariantReason::InvalidSchema)?;
        if plan
            .ensure_engagement_major_ceiling(old)
            .err()
            .map(ReaderError::reason)
            != Some(ErrorReason::Version(
                VersionErrorReason::MajorExceedsContext,
            ))
        {
            return Err(InvariantReason::VersionBoundary.into());
        }
    }
    Ok(())
}

/// Exercise request-array binding and version/profile gates using synthetic input.
///
/// Two leading bytes select document count and flags. Following eight-byte
/// big-endian integers are an explicitly test-only schema, not CBOR. Staging
/// stops just above local caps. The independent expected result uses raw numeric
/// bounds and a set; it does not call reader lookup to construct an oracle.
///
/// # Errors
/// Returns fixed selection, version, rejection-domain or synthetic-schema failures.
pub fn exercise_request_plan(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let count = usize::from(input.first().copied().unwrap_or(0)).min(
        MAX_REQUEST_PLAN_DOCUMENTS
            .checked_add(1)
            .ok_or(InvariantReason::InvalidSchema)?,
    );
    let flags = input.get(1).copied().unwrap_or(0);
    let profile = if flags & 1 != 0 {
        RequestPlanProfile::Edition2Draft
    } else {
        RequestPlanProfile::Iso2021
    };
    let has_info = flags & 2 != 0;
    let data = input.get(2..).unwrap_or(&[]);
    let maximum = MAX_DOCUMENT_SET_REFERENCES
        .checked_add(1)
        .ok_or(InvariantReason::InvalidSchema)?;
    let mut values = Vec::new();
    for bytes in data.as_chunks::<INDEX_BYTES>().0.iter().take(maximum) {
        values.push(u64::from_be_bytes(*bytes));
    }
    let doc =
        DocumentType::new("synthetic.document").map_err(|_| InvariantReason::InvalidSchema)?;
    let namespace =
        Namespace::new("synthetic.namespace").map_err(|_| InvariantReason::InvalidSchema)?;
    let id =
        ElementIdentifier::new("synthetic.element").map_err(|_| InvariantReason::InvalidSchema)?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)
        .map_err(|_| InvariantReason::InvalidSchema)?];
    let retained_elements = [RequestedElement::new(&id, RetentionIntent::IntendToRetain)];
    let retained_namespaces = [RequestedNamespace::new(&namespace, &retained_elements)
        .map_err(|_| InvariantReason::InvalidSchema)?];
    let documents: Vec<DisclosureRequest<'_>> = (0..count)
        .map(|index| {
            DisclosureRequest::new(
                &doc,
                if index % 2 == 0 {
                    &namespaces
                } else {
                    &retained_namespaces
                },
            )
        })
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let count_error = if count == 0 {
        Some(RequestPlanErrorReason::EmptyDocuments)
    } else if count > MAX_REQUEST_PLAN_DOCUMENTS {
        Some(RequestPlanErrorReason::TooManyDocuments)
    } else {
        None
    };
    if !has_info {
        return check(
            DeviceRequestPlan::new(profile, &documents, None),
            count_error,
            count,
            0,
            false,
        );
    }
    let ids: Vec<DocumentRequestId> = values.iter().copied().map(DocumentRequestId::new).collect();
    let unique: BTreeSet<u64> = values.iter().copied().collect();
    let expected = if ids.is_empty() {
        Some(RequestPlanErrorReason::EmptyDocumentSet)
    } else if ids.len() > MAX_DOCUMENT_SET_REFERENCES {
        Some(RequestPlanErrorReason::TooManyDocumentReferences)
    } else if unique.len() != ids.len() {
        Some(RequestPlanErrorReason::DuplicateDocumentReference)
    } else {
        None
    };
    let set = DocumentSet::new(&ids);
    if set.as_ref().err().map(|error| error.reason()) != expected.map(ErrorReason::RequestPlan) {
        return Err(InvariantReason::RejectionReason.into());
    }
    let Ok(set) = set else {
        return Ok(());
    };
    let sets = [set];
    let requirement = if flags & 4 != 0 {
        UseCaseRequirement::Mandatory
    } else {
        UseCaseRequirement::Optional
    };
    let purpose = match (flags >> 3) & 3 {
        1 => Some(StandardPurposeHint::IdentityVerification),
        2 => Some(StandardPurposeHint::DrivingPrivilegeVerification),
        3 => Some(StandardPurposeHint::AgeVerification),
        _ => None,
    };
    let cases = [RequestUseCase::new(requirement, &sets, purpose)
        .map_err(|_| InvariantReason::InvalidSchema)?];
    let bound = u64::try_from(count).map_err(|_| InvariantReason::InvalidSchema)?;
    let expected = count_error.or_else(|| {
        if profile == RequestPlanProfile::Iso2021 {
            Some(RequestPlanErrorReason::DraftFeatureNotAllowed)
        } else if values.iter().any(|value| *value >= bound) {
            Some(RequestPlanErrorReason::DocumentReferenceOutOfRange)
        } else {
            None
        }
    });
    check(
        DeviceRequestPlan::new(profile, &documents, Some(&cases)),
        expected,
        count,
        ids.len(),
        true,
    )
}
