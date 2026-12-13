// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DocumentCoverageDisposition, RequestCoverageDisposition, RequestCoveragePolicy,
    ResponseSizeAssessment, UseCaseSelection,
};
use mdoc_core::{
    DocumentRequestId, EncodedDeviceRequest, UnverifiedDeviceResponse, UnverifiedDisclosureMatch,
};
use zeroize::ZeroizeOnDrop;

pub(crate) struct StoredDocumentCoverage {
    pub(crate) id: DocumentRequestId,
    pub(crate) associated: usize,
    pub(crate) complete: usize,
    pub(crate) required: bool,
    pub(crate) disposition: DocumentCoverageDisposition,
    pub(crate) size: ResponseSizeAssessment,
}
/// Unverified batch/use-case coverage retaining all actual source owners.
/// Original association and selection arrays must remain alive; no success flag
/// can substitute for per-document coverage or resolve an issuer filter.
///
/// ```compile_fail
/// use mdoc_core::{EncodedDeviceRequest, UnverifiedDeviceResponse, UnverifiedDisclosureMatch};
/// use mdoc_verifier::{
///     RequestCoveragePolicy, UnverifiedRequestCoverage, VerificationError,
///     evaluate_request_coverage,
/// };
/// fn invalid<'a>(
///     request: &'a EncodedDeviceRequest<'a>,
///     response: &'a UnverifiedDeviceResponse<'a>,
///     matched: &'a UnverifiedDisclosureMatch<'a>,
///     policy: RequestCoveragePolicy,
/// ) -> Result<UnverifiedRequestCoverage<'a>, VerificationError> {
///     let associations = [matched];
///     evaluate_request_coverage(request, response, &associations, &[], policy)
/// }
/// ```
pub struct UnverifiedRequestCoverage<'a> {
    pub(crate) request: &'a EncodedDeviceRequest<'a>,
    pub(crate) response: &'a UnverifiedDeviceResponse<'a>,
    pub(crate) associations: &'a [&'a UnverifiedDisclosureMatch<'a>],
    pub(crate) selections: &'a [UseCaseSelection<'a>],
    pub(crate) policy: RequestCoveragePolicy,
    pub(crate) documents: Vec<StoredDocumentCoverage>,
    pub(crate) disposition: RequestCoverageDisposition,
    pub(crate) missing_mandatory: usize,
    pub(crate) unassigned_documents: usize,
    pub(crate) unselected_associations: usize,
}
// The allocation contains only public indices/counts/dispositions. Every PII
// byte remains borrowed through the original protected response/request owners.
impl ZeroizeOnDrop for UnverifiedRequestCoverage<'_> {}
impl<'a> UnverifiedRequestCoverage<'a> {
    /// Borrow the original encoded request and its plan/metadata.
    #[must_use]
    pub const fn request(&self) -> &'a EncodedDeviceRequest<'a> {
        self.request
    }
    /// Borrow the actual response whose documents were associated.
    #[must_use]
    pub const fn response(&self) -> &'a UnverifiedDeviceResponse<'a> {
        self.response
    }
    /// Borrow the exact input association array; response positions are not request IDs.
    #[must_use]
    pub const fn associations(&self) -> &'a [&'a UnverifiedDisclosureMatch<'a>] {
        self.associations
    }
    /// Borrow exactly one explicit route per selected use case, in caller order.
    #[must_use]
    pub const fn selections(&self) -> &'a [UseCaseSelection<'a>] {
        self.selections
    }
    /// Return the explicit public reader policy used for this assessment.
    #[must_use]
    pub const fn policy(&self) -> RequestCoveragePolicy {
        self.policy
    }
    /// Return aggregate unverified coverage, never authentication or acceptance.
    #[must_use]
    pub const fn disposition(&self) -> RequestCoverageDisposition {
        self.disposition
    }
    /// Count mandatory use cases with no explicit selected route.
    #[must_use]
    pub const fn missing_mandatory_use_cases(&self) -> usize {
        self.missing_mandatory
    }
    /// Count returned documents without any explicit association.
    #[must_use]
    pub const fn unassigned_document_count(&self) -> usize {
        self.unassigned_documents
    }
    /// Count associations targeting requests outside the selected route union.
    #[must_use]
    pub const fn unselected_association_count(&self) -> usize {
        self.unselected_associations
    }
    /// Iterate original indexed document requests, including unselected ones.
    pub fn documents(&self) -> impl Iterator<Item = RequestDocumentCoverage<'_>> {
        self.documents
            .iter()
            .map(|document| RequestDocumentCoverage {
                owner: self,
                document,
            })
    }
}
/// One indexed request result retaining its actual immutable batch owner.
pub struct RequestDocumentCoverage<'a> {
    owner: &'a UnverifiedRequestCoverage<'a>,
    document: &'a StoredDocumentCoverage,
}
impl ZeroizeOnDrop for RequestDocumentCoverage<'_> {}
impl<'a> RequestDocumentCoverage<'a> {
    /// Borrow the exact owner and its association/selection inputs.
    #[must_use]
    pub const fn owner(&self) -> &'a UnverifiedRequestCoverage<'a> {
        self.owner
    }
    /// Return the original request-array position, never a response position.
    #[must_use]
    pub const fn request_id(&self) -> DocumentRequestId {
        self.document.id
    }
    /// Count all explicitly associated instances, without counting aliases twice.
    #[must_use]
    pub const fn associated_document_count(&self) -> usize {
        self.document.associated
    }
    /// Count instances with complete exact-name/declared-alternative coverage.
    #[must_use]
    pub const fn complete_document_count(&self) -> usize {
        self.document.complete
    }
    /// Whether this request belongs to the selected route union, or all-request policy.
    #[must_use]
    pub const fn required(&self) -> bool {
        self.document.required
    }
    /// Return unverified per-request coverage, including unresolved issuer filters.
    #[must_use]
    pub const fn disposition(&self) -> DocumentCoverageDisposition {
        self.document.disposition
    }
    /// Compare whole plaintext response bytes with this original request's size hint.
    #[must_use]
    pub const fn response_size_assessment(&self) -> ResponseSizeAssessment {
        self.document.size
    }
}
impl core::fmt::Debug for UnverifiedRequestCoverage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedRequestCoverage(REDACTED)")
    }
}
impl core::fmt::Debug for RequestDocumentCoverage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RequestDocumentCoverage(REDACTED)")
    }
}
