// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed key-authorization failures without disclosed identifiers or evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum KeyAuthorizationErrorReason {
    /// The policy is an untagged map.
    #[error("expected reader key authorization map")]
    ExpectedMap,
    /// A present policy cannot be empty.
    #[error("empty reader key authorization map")]
    EmptyPolicy,
    /// Policy field names are untagged text.
    #[error("expected reader key authorization text field")]
    ExpectedTextKey,
    /// The selected closed schema has no such field.
    #[error("unexpected reader key authorization field")]
    UnexpectedField,
    /// Whole-namespace grants are an array.
    #[error("expected reader authorized namespace array")]
    ExpectedNamespaceArray,
    /// A present whole-namespace grant array is nonempty.
    #[error("empty reader authorized namespace array")]
    EmptyNamespaceArray,
    /// Individual namespace grants are a map.
    #[error("expected reader authorized element map")]
    ExpectedElementMap,
    /// A present individual namespace map is nonempty.
    #[error("empty reader authorized element map")]
    EmptyElementMap,
    /// Individual element grants are arrays.
    #[error("expected reader authorized element array")]
    ExpectedElementArray,
    /// A present individual element array is nonempty.
    #[error("empty reader authorized element array")]
    EmptyElementArray,
    /// Namespace identifiers are untagged text.
    #[error("expected reader authorized namespace text")]
    ExpectedNamespaceText,
    /// Element identifiers are untagged text.
    #[error("expected reader authorized element text")]
    ExpectedElementText,
    /// A namespace cannot receive both whole and individual grants.
    #[error("overlapping reader key authorization namespaces")]
    NamespaceOverlap,
    /// Namespace grant entries exceed local work policy.
    #[error("reader key authorization namespace count exceeded")]
    TooManyNamespaces,
    /// Individual element grants in one namespace exceed local work policy.
    #[error("reader key authorization element count exceeded")]
    TooManyElements,
    /// Aggregate individual element grants exceed local work policy.
    #[error("reader key authorization aggregate element count exceeded")]
    TooManyTotalElements,
    /// Nonempty device data requires a supplied authorization policy.
    #[error("missing reader device key authorizations")]
    MissingAuthorizations,
    /// At least one device element is outside the supplied policy.
    #[error("reader device element outside key authorizations")]
    ElementNotAuthorized,
}
