// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed response error-collection failures, without identifiers or peer codes.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ResponseErrorReason {
    /// Document errors are an untagged array.
    #[error("expected reader document error array")]
    ExpectedDocumentArray,
    /// A present document-error array is nonempty.
    #[error("empty reader document error array")]
    EmptyDocumentArray,
    /// The document-error entry count exceeds local policy.
    #[error("reader document error count exceeded")]
    TooManyDocumentErrors,
    /// Each document error is an untagged map.
    #[error("expected reader document error map")]
    ExpectedDocumentMap,
    /// Each document-error map has exactly one document/code pair.
    #[error("expected one reader document error pair")]
    ExpectedSingleDocumentError,
    /// Document identifiers are untagged text.
    #[error("expected reader document error identifier")]
    ExpectedDocumentTypeText,
    /// Element errors are a nonempty untagged namespace map.
    #[error("expected reader element error map")]
    ExpectedElementErrorMap,
    /// A present namespace map is nonempty.
    #[error("empty reader element error map")]
    EmptyElementErrorMap,
    /// Namespace labels are untagged text.
    #[error("expected reader error namespace text")]
    ExpectedNamespaceText,
    /// Per-namespace errors are an untagged map.
    #[error("expected reader error item map")]
    ExpectedErrorItemsMap,
    /// Per-namespace errors are nonempty.
    #[error("empty reader error item map")]
    EmptyErrorItemsMap,
    /// Element labels are untagged text.
    #[error("expected reader error element text")]
    ExpectedElementText,
    /// A peer data-handling code is a bare unsigned or negative CBOR integer.
    #[error("expected reader data handling error integer")]
    ExpectedErrorCodeInteger,
    /// Namespace count exceeds local policy.
    #[error("reader error namespace count exceeded")]
    TooManyNamespaces,
    /// Per-namespace error count exceeds local policy.
    #[error("reader error item count exceeded")]
    TooManyElements,
    /// Aggregate element error count exceeds local policy.
    #[error("reader aggregate error item count exceeded")]
    TooManyTotalElements,
}
