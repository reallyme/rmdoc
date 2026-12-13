// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed request-plan failures without identifiers, indices or private context.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum RequestPlanErrorReason {
    /// A plan must request at least one document.
    #[error("empty reader document request array")]
    EmptyDocuments,
    /// The local document count cap was exceeded.
    #[error("reader document request limit exceeded")]
    TooManyDocuments,
    /// The local aggregate selected-element cap was exceeded.
    #[error("reader request plan element limit exceeded")]
    TooManyTotalElements,
    /// A draft-only feature was supplied to the 2021 profile.
    #[error("draft reader request feature denied by profile")]
    DraftFeatureNotAllowed,
    /// A present use-case list must not be empty.
    #[error("empty reader request use case array")]
    EmptyUseCases,
    /// The local use-case count cap was exceeded.
    #[error("reader request use case limit exceeded")]
    TooManyUseCases,
    /// A use case must contain at least one alternative document set.
    #[error("empty reader request document alternatives")]
    EmptyDocumentSets,
    /// The local alternative-set count cap was exceeded.
    #[error("reader request document alternative limit exceeded")]
    TooManyDocumentSets,
    /// A document set must contain at least one document reference.
    #[error("empty reader request document set")]
    EmptyDocumentSet,
    /// The local per-set document-reference cap was exceeded.
    #[error("reader request document set limit exceeded")]
    TooManyDocumentReferences,
    /// Local request-generation policy excludes repeated IDs within one set.
    #[error("duplicate reader request document reference")]
    DuplicateDocumentReference,
    /// A reference does not identify a request in this exact plan.
    #[error("reader request document reference out of range")]
    DocumentReferenceOutOfRange,
    /// The local aggregate reference work cap was exceeded.
    #[error("reader request plan reference limit exceeded")]
    TooManyTotalReferences,
}
