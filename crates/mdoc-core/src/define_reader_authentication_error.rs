// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed reader-authentication input failures without identifiers or wire bytes.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ReaderAuthenticationErrorReason {
    /// Request and transcript use different explicitly selected encoding targets.
    #[error("reader authentication profile mismatch")]
    ProfileMismatch,
    /// Whole-request authentication is unavailable in the 2021 profile.
    #[error("reader whole-request authentication requires draft profile")]
    DraftFeatureNotAllowed,
    /// Payload or intermediate encoding exceeds the caller/local output budget.
    #[error("reader authentication payload exceeds output limit")]
    OutputTooLarge,
    /// A request assembly input selects another request or provenance object.
    #[error("reader authentication context mismatch")]
    ContextMismatch,
    /// The supplied protected request already has reader authentication.
    #[error("reader authentication is already assembled")]
    AlreadyAssembled,
    /// The selected authentication set is empty, oversized or duplicated.
    #[error("invalid reader authentication set")]
    InvalidSet,
    /// The supplied COSE wire value is not an untagged array.
    #[error("invalid reader authentication container")]
    InvalidContainer,
}
