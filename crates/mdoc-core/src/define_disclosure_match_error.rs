// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed failures for unverified per-document disclosure association.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DisclosureMatchErrorReason {
    /// Request and response were checked under different encoding targets.
    #[error("disclosure encoding profile mismatch")]
    ProfileMismatch,
    /// The indexed request and supplied document have different exact types.
    #[error("disclosure document type mismatch")]
    DocumentTypeMismatch,
    /// The opened item is associated with another actual request or request ID.
    #[error("encrypted disclosure request mismatch")]
    EncryptedRequestMismatch,
    /// Local matching policy rejects one identity in both signing containers.
    #[error("ambiguous disclosed element origin")]
    AmbiguousReturnedElement,
    /// A local inventory or comparison budget was exhausted.
    #[error("disclosure matching resource limit exceeded")]
    ResourceLimit,
}
