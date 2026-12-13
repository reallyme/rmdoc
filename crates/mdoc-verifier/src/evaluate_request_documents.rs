// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_request_coverage::StoredDocumentCoverage;
use crate::{
    DocumentCoverageDisposition as Disposition, RequestCoverageErrorReason as Reason,
    RequestCoveragePolicy, ResponseSizeAssessment, UnspecifiedMultiplicity, VerificationError,
};
use mdoc_core::{
    DocumentRequestId, EncodedDeviceRequest, ErrorReason, ReaderError, UnverifiedDeviceResponse,
    UnverifiedDisclosureMatch,
};

pub(crate) fn evaluate(
    request: &EncodedDeviceRequest<'_>,
    response: &UnverifiedDeviceResponse<'_>,
    associations: &[&UnverifiedDisclosureMatch<'_>],
    policy: RequestCoveragePolicy,
) -> Result<Vec<StoredDocumentCoverage>, VerificationError> {
    let mut documents = Vec::new();
    documents
        .try_reserve_exact(request.plan().documents().len())
        .map_err(|_| ReaderError::new(ErrorReason::AllocationFailed))?;
    let response_bytes = u64::try_from(response.as_encoded().len())
        .map_err(|_| ReaderError::new(ErrorReason::LengthOverflow))?;
    for index in 0..request.plan().documents().len() {
        let id = DocumentRequestId::new(
            u64::try_from(index).map_err(|_| ReaderError::new(ErrorReason::LengthOverflow))?,
        );
        let info = request
            .information()
            .and_then(|v| v.documents().iter().find(|v| v.document_id() == id));
        let unique = info.and_then(|v| v.options().unique_document_set_required);
        let mut associated = 0usize;
        let mut complete = 0usize;
        let mut filter = false;
        for association in associations.iter().filter(|v| v.request_id() == id) {
            associated = associated
                .checked_add(1)
                .ok_or_else(|| ReaderError::new(ErrorReason::LengthOverflow))?;
            if association.uncovered_element_count() == 0 {
                complete = complete
                    .checked_add(1)
                    .ok_or_else(|| ReaderError::new(ErrorReason::LengthOverflow))?;
            }
            filter |= association.issuer_filter_required();
        }
        let single = match unique {
            Some(value) => value,
            None => policy.unspecified_multiplicity == UnspecifiedMultiplicity::SingleDocument,
        };
        if single && associated > 1 {
            return Err(Reason::MultiplicityRejected.into());
        }
        // Every assigned instance must cover this request. One complete instance
        // never hides an incomplete one, and partial instances are never merged.
        let disposition = if associated == 0 || complete != associated {
            Disposition::Uncovered
        } else if filter {
            Disposition::PendingIssuerFilter
        } else {
            Disposition::Covered
        };
        let size = match info.and_then(|v| v.options().maximum_response_size) {
            None => ResponseSizeAssessment::Unspecified,
            Some(limit) if response_bytes <= limit => ResponseSizeAssessment::WithinHint,
            Some(_) => ResponseSizeAssessment::ExceedsHint,
        };
        documents.push(StoredDocumentCoverage {
            id,
            associated,
            complete,
            required: false,
            disposition,
            size,
        });
    }
    Ok(documents)
}
