// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ISO_MDL_NAMESPACE, IsoAttribute, MDL_DOCUMENT_TYPE, MdlError, MdlErrorReason};
use mdoc_core::DisclosureRequest;

/// Explicit retention permission from trusted deployment policy, never a wallet flag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MdlRetentionPolicy {
    /// Request transaction-only processing for every element.
    Forbid,
    /// A controller has established the applicable Union/national legal basis.
    /// This does not itself implement storage, consent or data-subject rights.
    AuthorizedByUnionOrNationalLaw,
}
/// Check mDL-specific disclosure minimization before encoding a generic request.
/// 2021 7.2.5 permits at most two age_over_NN requests. Regulation (EU) 2026/2266
/// Annex I requires no retention intention unless Union/national law authorizes it.
/// Applications must also enforce this policy on actual storage and derived data.
///
/// # Errors
/// Returns fixed document type, age syntax/count or retention policy reasons.
pub fn validate_mdl_disclosure_request(
    request: &DisclosureRequest<'_>,
    retention: MdlRetentionPolicy,
) -> Result<(), MdlError> {
    if request.document_type().as_str() != MDL_DOCUMENT_TYPE {
        return Err(MdlErrorReason::DocumentType.into());
    }
    check_selection(request, Some(retention))?;

    Ok(())
}

/// Shared per-document direct-request cap; full retrieval-phase accounting stays separate.
pub(crate) fn count_requested_ages(request: &DisclosureRequest<'_>) -> Result<usize, MdlError> {
    check_selection(request, None)
}
fn check_selection(
    request: &DisclosureRequest<'_>,
    retention: Option<MdlRetentionPolicy>,
) -> Result<usize, MdlError> {
    const MAX_AGE_THRESHOLDS: usize = 2;
    let mut ages = 0usize;
    for namespace in request.namespaces() {
        for element in namespace.elements() {
            if retention == Some(MdlRetentionPolicy::Forbid)
                && element.retention().intends_to_retain()
            {
                return Err(MdlErrorReason::RetentionNotAuthorized.into());
            }
            if namespace.namespace().as_str() == ISO_MDL_NAMESPACE
                && matches!(
                    IsoAttribute::from_identifier(element.identifier().as_str())?,
                    Some(IsoAttribute::AgeOver(_))
                )
            {
                ages = ages.checked_add(1).ok_or(MdlErrorReason::LengthOverflow)?;
                if ages > MAX_AGE_THRESHOLDS {
                    return Err(MdlErrorReason::TooManyAgeRequests.into());
                }
            }
        }
    }
    Ok(ages)
}
