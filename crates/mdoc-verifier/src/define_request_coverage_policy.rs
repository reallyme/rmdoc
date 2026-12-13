// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Local association cap: sixteen requested documents by thirty-two responses.
/// This bounds pairwise duplicate checks; it is not a standards limit.
pub const MAX_REQUEST_COVERAGE_ASSOCIATIONS: usize = 512;
/// Local selected use-case cap, not an ISO limit.
pub const MAX_REQUEST_COVERAGE_SELECTIONS: usize = 16;

/// Explicit local policy when uniqueDocSetRequired is undefined or unavailable.
/// These public configuration flags contain no identity or key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnspecifiedMultiplicity {
    /// Admit at most one associated document for this request.
    SingleDocument,
    /// Admit several associated documents; each must individually cover the request.
    MultipleDocuments,
}
/// Explicit local interpretation of shared response-document assignments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseReusePolicy {
    /// A response position can be assigned to only one request ID.
    Forbid,
    /// The same actual document can cover several explicitly associated requests.
    /// Establishing distinct credentials, credential subjects or physical
    /// documents requires separate evidence.
    Allow,
}
/// Caller policy for undefined multiplicity and cross-request document reuse.
/// No default silently enables either capability. Known true/false cardinality
/// hints take precedence over the undefined-multiplicity policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestCoveragePolicy {
    /// Reader behavior when a request has no explicit uniqueDocSetRequired value.
    pub unspecified_multiplicity: UnspecifiedMultiplicity,
    /// Whether one actual response position may serve several request IDs.
    pub response_reuse: ResponseReusePolicy,
}
/// Exact-name/declared-alternative coverage of an associated document request.
/// This public disposition contains no identity and is not authentication proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentCoverageDisposition {
    /// No associated instance, or at least one instance lacks selected fields.
    Uncovered,
    /// All associated instances have coverage, but their issuer filter is unchecked.
    PendingIssuerFilter,
    /// Every associated instance has per-document coverage and no issuer filter.
    Covered,
}
/// Whole actual plaintext DeviceResponse length versus one request's byte hint.
/// Exceeding the hint is reported; rejection policy is outside DIS 10.2.4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseSizeAssessment {
    /// The original document request supplied no size hint.
    Unspecified,
    /// Actual whole-response bytes fit this original hint.
    WithinHint,
    /// Actual whole-response bytes exceed this original hint, including zero.
    ExceedsHint,
}
/// Aggregate unverified coverage, never a valid credential or satisfied DocRequest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestCoverageDisposition {
    /// Peer processing status reports failure; no coverage success is inferred.
    PeerReportedFailure,
    /// Some returned document or association is outside the chosen mapping/routes.
    MappingIncomplete,
    /// Required fields/cases are uncovered, or no use case was selected.
    Uncovered,
    /// Every selected route has coverage, with issuer filters still unchecked.
    PendingIssuerFilters,
    /// Every selected route has unverified coverage and complete mapping accounting.
    Covered,
}
