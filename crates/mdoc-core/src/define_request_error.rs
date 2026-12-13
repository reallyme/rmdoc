// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed disclosure-selection failures, with no identifiers or private context.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum RequestErrorReason {
    /// A selection must name at least one namespace.
    #[error("empty reader request namespace set")]
    EmptyNamespaces,
    /// The local namespace work limit was exceeded.
    #[error("reader request namespace limit exceeded")]
    TooManyNamespaces,
    /// Each selected namespace must name at least one data element.
    #[error("empty reader request element set")]
    EmptyElements,
    /// The local per-namespace element work limit was exceeded.
    #[error("reader request namespace element limit exceeded")]
    TooManyElements,
    /// The local aggregate element work limit was exceeded.
    #[error("reader request aggregate element limit exceeded")]
    TooManyTotalElements,
    /// A namespace name appears more than once in a selection.
    #[error("duplicate reader request namespace")]
    DuplicateNamespace,
    /// A data-element name appears more than once within one namespace.
    #[error("duplicate reader request element")]
    DuplicateElement,
}
