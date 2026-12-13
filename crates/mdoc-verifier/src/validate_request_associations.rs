// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    MAX_REQUEST_COVERAGE_ASSOCIATIONS, MAX_REQUEST_COVERAGE_SELECTIONS,
    RequestCoverageErrorReason as Reason, RequestCoveragePolicy, ResponseReusePolicy,
    UseCaseSelection, VerificationError,
};
use mdoc_core::{
    EncodedDeviceRequest, ErrorReason, MAX_RESPONSE_DOCUMENTS, ReaderError, ResponseDocument,
    UnverifiedDeviceResponse, UnverifiedDisclosureMatch,
};

pub(crate) fn validate(
    request: &EncodedDeviceRequest<'_>,
    response: &UnverifiedDeviceResponse<'_>,
    associations: &[&UnverifiedDisclosureMatch<'_>],
    selections: &[UseCaseSelection<'_>],
    policy: RequestCoveragePolicy,
    total_documents: usize,
    locate: impl Fn(&ResponseDocument<'_>) -> Result<usize, VerificationError>,
) -> Result<usize, VerificationError> {
    if total_documents > MAX_RESPONSE_DOCUMENTS
        || associations.len() > MAX_REQUEST_COVERAGE_ASSOCIATIONS
        || selections.len() > MAX_REQUEST_COVERAGE_SELECTIONS
    {
        return Err(Reason::ResourceLimit.into());
    }
    for (index, selection) in selections.iter().enumerate() {
        if !core::ptr::eq(selection.request(), request) {
            return Err(Reason::ContextMismatch.into());
        }
        if selections
            .iter()
            .take(index)
            .any(|v| v.use_case_index() == selection.use_case_index())
        {
            return Err(Reason::DuplicateUseCase.into());
        }
    }
    let mut assigned = [false; MAX_RESPONSE_DOCUMENTS];
    let mut positions = [0; MAX_REQUEST_COVERAGE_ASSOCIATIONS];
    for (index, association) in associations.iter().enumerate() {
        if !core::ptr::eq(association.request(), request)
            || !core::ptr::eq(association.document().response(), response)
        {
            return Err(Reason::ContextMismatch.into());
        }
        request.plan().document(association.request_id())?;
        let position = locate(association.document())?;
        for (previous, previous_position) in associations.iter().zip(&positions).take(index) {
            if *previous_position == position {
                if previous.request_id() == association.request_id() {
                    return Err(Reason::DuplicateAssociation.into());
                }
                if policy.response_reuse == ResponseReusePolicy::Forbid {
                    return Err(Reason::ResponseReuseRejected.into());
                }
            }
        }
        *positions.get_mut(index).ok_or(Reason::ResourceLimit)? = position;
        *assigned
            .get_mut(..total_documents)
            .and_then(|positions| positions.get_mut(position))
            .ok_or(Reason::ContextMismatch)? = true;
    }
    let count = assigned.iter().filter(|v| **v).count();
    total_documents
        .checked_sub(count)
        .ok_or_else(|| ReaderError::new(ErrorReason::InvalidByteRange).into())
}
