// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DocumentCoverageDisposition, RequestCoverageDisposition as Disposition,
    RequestCoverageErrorReason as Reason, RequestCoveragePolicy, UnverifiedRequestCoverage,
    UseCaseSelection, VerificationError,
};
use mdoc_core::{
    EncodedDeviceRequest, ErrorReason, IsoEncodingProfile, ProtocolVersion, ReaderError,
    RequestPlanProfile, ResponseStatus, ResponseWireErrorReason, UnverifiedDeviceResponse,
    UnverifiedDisclosureMatch,
};

/// Assess explicit batch associations and one chosen set per selected use case.
/// DIS 10.2.5/.8 require every mandatory case and at least one case. Without
/// use cases this API assesses all requested documents as local coverage policy;
/// 2021 does not define aggregate interpretation. No partial documents merge.
/// Actual request/response and original input arrays are retained. Root coverage
/// never proves authentication, mDL age equivalence, delivery or acceptance.
/// # Errors
/// Return fixed context/profile/version, duplicate/reuse/cardinality or resource reasons.
pub fn evaluate_request_coverage<'a>(
    request: &'a EncodedDeviceRequest<'a>,
    response: &'a UnverifiedDeviceResponse<'a>,
    associations: &'a [&'a UnverifiedDisclosureMatch<'a>],
    selections: &'a [UseCaseSelection<'a>],
    policy: RequestCoveragePolicy,
) -> Result<UnverifiedRequestCoverage<'a>, VerificationError> {
    // An encrypted group is not an empty document array. Until decrypted
    // evidence participates in this evaluator, require the plain-response lane.
    if response.encrypted_document_count() != 0 {
        return Err(ReaderError::new(ErrorReason::ResponseWire(
            ResponseWireErrorReason::UnsupportedEncryptedDocuments,
        ))
        .into());
    }
    validate_response_context(request, response)?;
    let unassigned_documents = crate::validate_request_associations::validate(
        request,
        response,
        associations,
        selections,
        policy,
        response.document_count(),
        |document| {
            if document.encrypted_group().is_some() {
                return Err(Reason::ContextMismatch.into());
            }
            Ok(document.position())
        },
    )?;
    evaluate(
        request,
        response,
        associations,
        selections,
        policy,
        unassigned_documents,
    )
}

pub(crate) fn validate_response_context(
    request: &EncodedDeviceRequest<'_>,
    response: &UnverifiedDeviceResponse<'_>,
) -> Result<(), VerificationError> {
    let profile = match request.plan().profile() {
        RequestPlanProfile::Iso2021 => IsoEncodingProfile::Iso2021,
        RequestPlanProfile::Edition2Draft => IsoEncodingProfile::Edition2Draft,
    };
    if response.encoding_profile() != profile {
        return Err(Reason::ProfileMismatch.into());
    }
    let version = ProtocolVersion::parse(request.wire_version())?;
    response
        .version()
        .ensure_major_not_newer_than(version)
        .map_err(|_| {
            ReaderError::new(ErrorReason::ResponseWire(
                ResponseWireErrorReason::RequestMajorExceeded,
            ))
        })?;
    response.version().ensure_supported_major()?;
    Ok(())
}

pub(crate) fn evaluate<'a>(
    request: &'a EncodedDeviceRequest<'a>,
    response: &'a UnverifiedDeviceResponse<'a>,
    associations: &'a [&'a UnverifiedDisclosureMatch<'a>],
    selections: &'a [UseCaseSelection<'a>],
    policy: RequestCoveragePolicy,
    unassigned_documents: usize,
) -> Result<UnverifiedRequestCoverage<'a>, VerificationError> {
    let mut documents =
        crate::evaluate_request_documents::evaluate(request, response, associations, policy)?;
    let mut missing_mandatory = 0usize;
    if let Some(cases) = request.plan().use_cases() {
        for (index, case) in cases.iter().enumerate() {
            if case.requirement().is_mandatory()
                && !selections.iter().any(|v| v.use_case_index() == index)
            {
                missing_mandatory = missing_mandatory
                    .checked_add(1)
                    .ok_or_else(|| ReaderError::new(ErrorReason::LengthOverflow))?;
            }
        }
        for selected in selections {
            for id in selected.document_set().request_ids() {
                let index = usize::try_from(id.value()).map_err(|_| Reason::ContextMismatch)?;
                documents
                    .get_mut(index)
                    .ok_or(Reason::ContextMismatch)?
                    .required = true;
            }
        }
    } else {
        if !selections.is_empty() {
            return Err(Reason::UseCasesAbsent.into());
        }
        for document in &mut documents {
            document.required = true;
        }
    }
    let mut unselected_associations = 0usize;
    for association in associations {
        let index = usize::try_from(association.request_id().value())
            .map_err(|_| Reason::ContextMismatch)?;
        if !documents
            .get(index)
            .ok_or(Reason::ContextMismatch)?
            .required
        {
            unselected_associations = unselected_associations
                .checked_add(1)
                .ok_or_else(|| ReaderError::new(ErrorReason::LengthOverflow))?;
        }
    }
    let uncovered = documents
        .iter()
        .any(|v| v.required && v.disposition == DocumentCoverageDisposition::Uncovered);
    let pending = documents
        .iter()
        .any(|v| v.required && v.disposition == DocumentCoverageDisposition::PendingIssuerFilter);
    let disposition = if response.status() != ResponseStatus::NormalProcessing {
        Disposition::PeerReportedFailure
    } else if unassigned_documents > 0 || unselected_associations > 0 {
        Disposition::MappingIncomplete
    } else if uncovered
        || missing_mandatory > 0
        || (request.plan().use_cases().is_some() && selections.is_empty())
    {
        Disposition::Uncovered
    } else if pending {
        Disposition::PendingIssuerFilters
    } else {
        Disposition::Covered
    };
    Ok(UnverifiedRequestCoverage {
        request,
        response,
        associations,
        selections,
        policy,
        documents,
        disposition,
        missing_mandatory,
        unassigned_documents,
        unselected_associations,
    })
}
