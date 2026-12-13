// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed shared-format preparation failures, without credential/dependency text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum SsiInputErrorReason {
    /// The shared decoder rejected its supported format/limits.
    #[error("shared issuer decoder rejected input")]
    SharedDecodeRejected,
    /// A valid received wrapper cannot survive the shared model's reconstruction.
    #[error("unsupported issuer item wrapper representation")]
    UnsupportedIssuerItemWrapper,
    /// The shared document type differs from the actual received document.
    #[error("shared issuer document type mismatch")]
    DocumentTypeMismatch,
    /// The shared decoder reconstructed different complete issuerAuth bytes.
    #[error("shared issuer authentication encoding mismatch")]
    IssuerAuthMismatch,
    /// Optional namespace presence was changed.
    #[error("shared issuer namespace presence mismatch")]
    NamespacePresenceMismatch,
    /// The shared namespace count differs.
    #[error("shared issuer namespace count mismatch")]
    NamespaceCountMismatch,
    /// An exact namespace is absent in the shared model.
    #[error("shared issuer namespace missing")]
    MissingNamespace,
    /// A namespace's item count/order cannot be mapped exactly.
    #[error("shared issuer item count mismatch")]
    ItemCountMismatch,
    /// The shared item lost its tag 24 identity.
    #[error("shared issuer item tag mismatch")]
    ItemTagMismatch,
    /// The embedded received item bytes differ.
    #[error("shared issuer item payload mismatch")]
    ItemPayloadMismatch,
    /// A checked namespace-local counter overflowed.
    #[error("shared issuer input count overflow")]
    LengthOverflow,
}
