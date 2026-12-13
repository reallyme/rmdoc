// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed device-namespace failures without identity data or provider diagnostics.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DeviceNamespacesErrorReason {
    /// The wrapped device namespace collection is an untagged map.
    #[error("expected reader device namespace map")]
    ExpectedMap,
    /// Namespace keys are untagged text.
    #[error("expected reader device namespace text key")]
    ExpectedNamespaceKey,
    /// Each namespace contains an untagged element map.
    #[error("expected reader device element map")]
    ExpectedElementMap,
    /// A present namespace contains at least one element.
    #[error("empty reader device element map")]
    EmptyElements,
    /// Element identifiers are untagged text.
    #[error("expected reader device element text key")]
    ExpectedElementKey,
    /// Namespace count exceeds local work policy.
    #[error("reader device namespace count exceeded")]
    TooManyNamespaces,
    /// Element count in one namespace exceeds local work policy.
    #[error("reader device namespace element count exceeded")]
    TooManyElements,
    /// Aggregate element count exceeds local work policy.
    #[error("reader device aggregate element count exceeded")]
    TooManyTotalElements,
}
