// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed issuer-namespace failures without disclosed values or dependency messages.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum IssuerNamespacesErrorReason {
    /// The namespace collection is an untagged map.
    #[error("expected reader issuer namespace map")]
    ExpectedMap,
    /// Namespace keys are untagged text.
    #[error("expected reader issuer namespace text key")]
    ExpectedTextKey,
    /// A present collection contains at least one namespace.
    #[error("empty reader issuer namespace map")]
    EmptyNamespaces,
    /// A namespace contains an untagged item array.
    #[error("expected reader issuer namespace item array")]
    ExpectedArray,
    /// A present namespace contains at least one item.
    #[error("empty reader issuer namespace item array")]
    EmptyItems,
    /// Namespace count exceeds local work policy.
    #[error("reader issuer namespace count exceeded")]
    TooManyNamespaces,
    /// Item count in one namespace exceeds local work policy.
    #[error("reader issuer namespace item count exceeded")]
    TooManyItems,
    /// Aggregate item count exceeds local work policy.
    #[error("reader issuer aggregate item count exceeded")]
    TooManyTotalItems,
    /// Two items in one namespace use the same digest ID.
    #[error("duplicate reader issuer namespace digest ID")]
    DuplicateDigestId,
    /// Two items in one namespace use the same element identifier.
    #[error("duplicate reader issuer namespace element identifier")]
    DuplicateElementIdentifier,
}
