// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed request-coverage failures without identifiers or disclosed evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum RequestCoverageErrorReason {
    /// An input belongs to a different actual request or response object.
    #[error("request coverage context mismatch")]
    ContextMismatch,
    /// Each received encrypted group needs one matching successful opening.
    #[error("encrypted response group openings are incomplete or duplicated")]
    EncryptedGroupsIncomplete,
    /// Request and response were checked under different encoding targets.
    #[error("request coverage profile mismatch")]
    ProfileMismatch,
    /// An explicit use-case selector was supplied for a request without use cases.
    #[error("request has no use cases")]
    UseCasesAbsent,
    /// A use-case index is outside the actual original array.
    #[error("request use case index out of range")]
    UseCaseIndex,
    /// A selected document-set index is outside its actual use case.
    #[error("request document set index out of range")]
    DocumentSetIndex,
    /// More than one selected route targets the same use case.
    #[error("duplicate selected request use case")]
    DuplicateUseCase,
    /// A request/response-position pair appears more than once.
    #[error("duplicate request response association")]
    DuplicateAssociation,
    /// Caller policy excludes assigning one response document to several requests.
    #[error("request response reuse rejected")]
    ResponseReuseRejected,
    /// More than one associated document violates explicit cardinality policy.
    #[error("request response multiplicity rejected")]
    MultiplicityRejected,
    /// A local association or selection count limit was exceeded.
    #[error("request coverage resource limit exceeded")]
    ResourceLimit,
}
