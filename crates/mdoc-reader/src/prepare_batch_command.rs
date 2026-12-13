// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{DocumentRequestId, EncodedDeviceRequest, MAX_RESPONSE_DOCUMENTS};
use mdoc_verifier::{
    MAX_REQUEST_COVERAGE_ASSOCIATIONS, MAX_REQUEST_COVERAGE_SELECTIONS, RequestCoveragePolicy,
    ResponseReusePolicy, UnspecifiedMultiplicity, UseCaseSelection,
};
use rmdoc_proto_codec::RequestError;
use rmdoc_proto_codec::v1::{
    BatchAgeRequirement, BatchAssociationMode, BatchMultiplicity, BatchResponseReuse,
    BatchSizePolicy, RequestErrorReason as Reason, VerifyBatchRequest,
    batch_source_association::Source,
};

pub(crate) fn prepare(
    command: &VerifyBatchRequest,
    request: &EncodedDeviceRequest<'_>,
) -> Result<RequestCoveragePolicy, RequestError> {
    let acceptance = command
        .acceptance
        .as_option()
        .ok_or(Reason::InvalidMetadata)?;
    if !matches!(
        acceptance.age_requirement.as_known(),
        Some(BatchAgeRequirement::Answered | BatchAgeRequirement::Positive)
    ) || !matches!(
        acceptance.size_policy.as_known(),
        Some(BatchSizePolicy::ReportOnly | BatchSizePolicy::RejectExceededHint)
    ) {
        return Err(Reason::InvalidMetadata.into());
    }
    let multiplicity = match command.multiplicity.as_known() {
        Some(BatchMultiplicity::SingleDocument) => UnspecifiedMultiplicity::SingleDocument,
        Some(BatchMultiplicity::MultipleDocuments) => UnspecifiedMultiplicity::MultipleDocuments,
        _ => return Err(Reason::InvalidMetadata.into()),
    };
    let reuse = match command.response_reuse.as_known() {
        Some(BatchResponseReuse::Forbid) => ResponseReusePolicy::Forbid,
        Some(BatchResponseReuse::Allow) => ResponseReusePolicy::Allow,
        _ => return Err(Reason::InvalidMetadata.into()),
    };
    let automatic = automatic(command)?;
    if (!automatic && command.associations.is_empty())
        || (automatic && !command.associations.is_empty())
        || command.associations.len() > MAX_REQUEST_COVERAGE_ASSOCIATIONS
        || command.routes.len() > MAX_REQUEST_COVERAGE_SELECTIONS
    {
        return Err(Reason::InvalidSelection.into());
    }
    for (index, association) in command.associations.iter().enumerate() {
        request
            .plan()
            .document(DocumentRequestId::new(association.request_id))
            .map_err(|_| Reason::InvalidReference)?;
        match association.source.as_ref() {
            Some(Source::PlainDocumentIndex(position))
                if usize::try_from(*position).map_err(|_| Reason::InvalidReference)?
                    < MAX_RESPONSE_DOCUMENTS => {}
            Some(Source::Encrypted(source))
                if usize::try_from(source.group_index).map_err(|_| Reason::InvalidReference)?
                    < MAX_RESPONSE_DOCUMENTS
                    && usize::try_from(source.document_index)
                        .map_err(|_| Reason::InvalidReference)?
                        < MAX_RESPONSE_DOCUMENTS => {}
            _ => return Err(Reason::InvalidReference.into()),
        }
        for previous in command.associations.iter().take(index) {
            if previous.source == association.source
                && (previous.request_id == association.request_id
                    || reuse == ResponseReusePolicy::Forbid)
            {
                return Err(Reason::InvalidReference.into());
            }
        }
    }
    let required = selected_requests(command, request)?;
    if !automatic {
        for (index, selected) in required
            .iter()
            .take(request.plan().documents().len())
            .enumerate()
        {
            let assigned = command
                .associations
                .iter()
                .any(|association| usize::try_from(association.request_id).ok() == Some(index));
            if assigned != *selected {
                return Err(Reason::InvalidSelection.into());
            }
        }
    }
    Ok(RequestCoveragePolicy {
        unspecified_multiplicity: multiplicity,
        response_reuse: reuse,
    })
}

pub(crate) fn automatic(command: &VerifyBatchRequest) -> Result<bool, RequestError> {
    match command
        .association_mode
        .as_ref()
        .map(|value| value.as_known())
    {
        None | Some(Some(BatchAssociationMode::Explicit)) => Ok(false),
        Some(Some(BatchAssociationMode::UniqueDocumentType)) => Ok(true),
        _ => Err(Reason::InvalidMetadata.into()),
    }
}
pub(crate) fn selected_requests(
    command: &VerifyBatchRequest,
    request: &EncodedDeviceRequest<'_>,
) -> Result<[bool; mdoc_core::MAX_REQUEST_PLAN_DOCUMENTS], RequestError> {
    for (index, route) in command.routes.iter().enumerate() {
        UseCaseSelection::new(
            request,
            usize::try_from(route.use_case_index).map_err(|_| Reason::InvalidReference)?,
            usize::try_from(route.document_set_index).map_err(|_| Reason::InvalidReference)?,
        )
        .map_err(|_| Reason::InvalidReference)?;
        if command
            .routes
            .iter()
            .take(index)
            .any(|previous| previous.use_case_index == route.use_case_index)
        {
            return Err(Reason::InvalidReference.into());
        }
    }
    let mut required =
        [request.plan().use_cases().is_none(); mdoc_core::MAX_REQUEST_PLAN_DOCUMENTS];
    if let Some(cases) = request.plan().use_cases() {
        if command.routes.is_empty() {
            return Err(Reason::InvalidSelection.into());
        }
        for (index, case) in cases.iter().enumerate() {
            if case.requirement() == mdoc_core::UseCaseRequirement::Mandatory
                && !command
                    .routes
                    .iter()
                    .any(|route| usize::try_from(route.use_case_index).ok() == Some(index))
            {
                return Err(Reason::InvalidSelection.into());
            }
        }
        for route in &command.routes {
            let selected = UseCaseSelection::new(
                request,
                usize::try_from(route.use_case_index).map_err(|_| Reason::InvalidReference)?,
                usize::try_from(route.document_set_index).map_err(|_| Reason::InvalidReference)?,
            )
            .map_err(|_| Reason::InvalidReference)?;
            for id in selected.document_set().request_ids() {
                *required
                    .get_mut(usize::try_from(id.value()).map_err(|_| Reason::InvalidReference)?)
                    .ok_or(Reason::InvalidReference)? = true;
            }
        }
    }
    Ok(required)
}
