// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    RequestCoverageErrorReason as Reason, RequestCoveragePolicy, UnverifiedRequestCoverage,
    UseCaseSelection, VerificationError,
};
use mdoc_core::{
    EncodedDeviceRequest, MAX_RESPONSE_DOCUMENTS, ResponseDocument, UnverifiedDeviceResponse,
    UnverifiedDisclosureMatch, UnverifiedEncryptedPlaintext,
};
use mdoc_crypto::OpenedEncryptedDocuments;
use zeroize::ZeroizeOnDrop;

/// Structural disclosure coverage across the original response and its opened groups.
pub struct OpenedRequestCoverage<'a> {
    coverage: UnverifiedRequestCoverage<'a>,
    opened_groups: &'a [&'a OpenedEncryptedDocuments<'a>],
}

impl ZeroizeOnDrop for OpenedRequestCoverage<'_> {}

impl<'a> OpenedRequestCoverage<'a> {
    /// Borrow the original coverage for all associations and selected use cases.
    #[must_use]
    pub const fn coverage(&self) -> &UnverifiedRequestCoverage<'a> {
        &self.coverage
    }

    /// Borrow the successful openings included in the assessment.
    #[must_use]
    pub const fn opened_groups(&self) -> &'a [&'a OpenedEncryptedDocuments<'a>] {
        self.opened_groups
    }
}

/// Assess plain and encrypted disclosures together. The reader supplies one
/// opening for every received group. An encrypted document can only cover its
/// group's request ID, and its bytes must come from that exact opening.
/// # Errors
/// Returns fixed errors for incomplete groups, mismatched sources, invalid
/// selections and associations, unsupported versions, or exhausted bounds.
pub fn evaluate_opened_request_coverage<'a>(
    request: &'a EncodedDeviceRequest<'a>,
    response: &'a UnverifiedDeviceResponse<'a>,
    opened_groups: &'a [&'a OpenedEncryptedDocuments<'a>],
    associations: &'a [&'a UnverifiedDisclosureMatch<'a>],
    selections: &'a [UseCaseSelection<'a>],
    policy: RequestCoveragePolicy,
) -> Result<OpenedRequestCoverage<'a>, VerificationError> {
    crate::evaluate_request_coverage::validate_response_context(request, response)?;
    let (groups, total_documents) = index_groups(request, response, opened_groups)?;
    let unassigned = crate::validate_request_associations::validate(
        request,
        response,
        associations,
        selections,
        policy,
        total_documents,
        |document| locate(document, response.document_count(), &groups),
    )?;
    let coverage = crate::evaluate_request_coverage::evaluate(
        request,
        response,
        associations,
        selections,
        policy,
        unassigned,
    )?;
    Ok(OpenedRequestCoverage {
        coverage,
        opened_groups,
    })
}

struct Group<'a> {
    opened: &'a OpenedEncryptedDocuments<'a>,
    view: UnverifiedEncryptedPlaintext<'a>,
    start: usize,
}

fn index_groups<'a>(
    request: &EncodedDeviceRequest<'_>,
    response: &UnverifiedDeviceResponse<'_>,
    opened_groups: &'a [&'a OpenedEncryptedDocuments<'a>],
) -> Result<([Option<Group<'a>>; MAX_RESPONSE_DOCUMENTS], usize), VerificationError> {
    if opened_groups.len() != response.encrypted_document_count() {
        return Err(Reason::EncryptedGroupsIncomplete.into());
    }
    let mut groups = [const { None }; MAX_RESPONSE_DOCUMENTS];
    let mut total = response.document_count();
    for opened in opened_groups {
        let binding = opened.binding();
        if !core::ptr::eq(binding.request(), request)
            || !core::ptr::eq(binding.response(), response)
            || !opened_groups
                .first()
                .is_some_and(|first| first.binding().same_session(binding))
        {
            return Err(Reason::ContextMismatch.into());
        }
        let slot = groups
            .get_mut(binding.position())
            .ok_or(Reason::ResourceLimit)?;
        if slot.is_some() {
            return Err(Reason::EncryptedGroupsIncomplete.into());
        }
        let view = opened.view()?;
        let start = total;
        total = total
            .checked_add(view.document_count())
            .filter(|total| *total <= MAX_RESPONSE_DOCUMENTS)
            .ok_or(Reason::ResourceLimit)?;
        *slot = Some(Group {
            opened,
            view,
            start,
        });
    }
    Ok((groups, total))
}

fn locate(
    document: &ResponseDocument<'_>,
    plain_count: usize,
    groups: &[Option<Group<'_>>],
) -> Result<usize, VerificationError> {
    let position = document.position();
    let Some(binding) = document.encrypted_group() else {
        return if position < plain_count {
            Ok(position)
        } else {
            Err(Reason::ContextMismatch.into())
        };
    };
    let group = groups
        .get(binding.position())
        .and_then(Option::as_ref)
        .ok_or(Reason::ContextMismatch)?;
    if !core::ptr::eq(binding, group.opened.binding())
        || !group
            .view
            .document_cbor_at(position)?
            .is_some_and(|span| core::ptr::eq(span, document.as_encoded()))
    {
        return Err(Reason::ContextMismatch.into());
    }
    group
        .start
        .checked_add(position)
        .ok_or_else(|| Reason::ResourceLimit.into())
}

impl core::fmt::Debug for OpenedRequestCoverage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OpenedRequestCoverage(REDACTED)")
    }
}
