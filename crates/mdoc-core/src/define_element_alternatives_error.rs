// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed draft alternative-request failures without names, indices or private data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ElementAlternativesErrorReason {
    /// An alternative set must contain at least one element reference.
    #[error("empty reader alternative element set")]
    EmptyElementSet,
    /// The local reference count within one set was exceeded.
    #[error("reader alternative element set limit exceeded")]
    TooManyElements,
    /// Local generation policy excludes a repeated qualified element within one set.
    #[error("duplicate reader alternative element reference")]
    DuplicateElement,
    /// A rule must offer at least one alternative set.
    #[error("empty reader alternative set array")]
    EmptyAlternatives,
    /// The local alternative-set count within one rule was exceeded.
    #[error("reader alternative set count limit exceeded")]
    TooManyAlternatives,
    /// The source field is absent from the original direct request selection.
    #[error("reader alternative source is not requested")]
    RequestedElementNotSelected,
    /// A present alternative-rule group must contain at least one rule.
    #[error("empty reader alternative rule array")]
    EmptyRules,
    /// The local per-document rule count was exceeded.
    #[error("reader alternative rule count limit exceeded")]
    TooManyRules,
    /// Local generation policy permits only one rule for each source field.
    #[error("duplicate reader alternative source rule")]
    DuplicateRequestedElement,
    /// The local aggregate alternative-reference work cap was exceeded.
    #[error("reader alternative reference work limit exceeded")]
    TooManyTotalElements,
    /// A rule was bound to another request, even if the document types match.
    #[error("reader alternative request context mismatch")]
    WrongRequestContext,
    /// This model is supported only for the edition-2 draft profile.
    #[error("reader alternative request requires draft profile")]
    DraftProfileRequired,
}
