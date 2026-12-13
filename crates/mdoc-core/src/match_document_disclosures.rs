// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::create_disclosure_inventory::inventory;
use crate::evaluate_disclosure_elements::{Work, evaluate};
use crate::{
    DisclosureMatchErrorReason as Reason, DocumentRequestId, ElementDisclosureDisposition,
    EncodedDeviceRequest, ProtocolVersion, ReaderError, ResponseDocument, ResponseWireErrorReason,
    UnverifiedDisclosureMatch,
};

/// Assess exact-name/declared-alternative coverage by one explicitly chosen document.
/// 2021 8.3.2.1.2.1/.2 and DIS 10.2.4/10.3.3 distinguish a requested
/// selection from selectively returned values. False/null count as present values;
/// error reports do not. All alternative members must occur in this same document.
/// No request index is inferred from response position or equal document types.
///
/// Coverage is separate from issuer/device authentication, issuer AKI filters,
/// mDL age-attestation equivalence, aggregate use cases, actual request delivery,
/// freshness and application acceptance. Borrowed PII stays with original owners.
/// # Errors
/// Return fixed index, profile/type/version, ambiguity, resource or model reasons.
pub fn match_document_disclosures<'a>(
    request: &'a EncodedDeviceRequest<'a>,
    request_id: DocumentRequestId,
    document: &'a ResponseDocument<'a>,
) -> Result<UnverifiedDisclosureMatch<'a>, ReaderError> {
    if let Some(binding) = document.encrypted_group()
        && (!core::ptr::eq(binding.request(), request)
            || binding.group().request_id() != request_id)
    {
        return Err(Reason::EncryptedRequestMismatch.into());
    }
    let selection = request.plan().document(request_id)?;
    if document.response().encoding_profile() != request.plan().profile().encoding_profile() {
        return Err(Reason::ProfileMismatch.into());
    }
    if document.document_type().as_str() != selection.document_type().as_str() {
        return Err(Reason::DocumentTypeMismatch.into());
    }
    let version = ProtocolVersion::parse(request.wire_version())?;
    document
        .response()
        .version()
        .ensure_major_not_newer_than(version)
        .map_err(|_| ResponseWireErrorReason::RequestMajorExceeded)?;
    document.response().version().ensure_supported_major()?;
    let information = request
        .information()
        .and_then(|v| v.documents().iter().find(|v| v.document_id() == request_id));
    let alternatives = information.and_then(|v| v.options().alternatives);
    let issuer_filter_required =
        information.is_some_and(|v| v.options().issuer_identifiers.is_some());
    let mut work = Work::new();
    let mut fields = inventory(document, &mut work)?;
    let matches = evaluate(selection, alternatives, &mut fields, &mut work)?;
    let uncovered = matches
        .iter()
        .filter(|v| v.disposition == ElementDisclosureDisposition::Uncovered)
        .count();
    let unused = fields.iter().filter(|v| !v.used).count();
    Ok(UnverifiedDisclosureMatch {
        request,
        document,
        request_id,
        fields,
        matches,
        uncovered,
        unused,
        issuer_filter_required,
    })
}
