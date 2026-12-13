// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed version failures with no received text or numeric fingerprint.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum VersionErrorReason {
    /// Input exceeds the local version-text work bound.
    #[error("reader version exceeds its byte limit")]
    TextTooLong,
    /// The selected lexical profile requires two ASCII decimal components.
    #[error("invalid reader version syntax")]
    InvalidSyntax,
    /// This reader does not implement the received major version.
    #[error("unsupported reader major version")]
    UnsupportedMajor,
    /// The version's major number exceeds the supplied context's major number.
    #[error("reader major version exceeds its context")]
    MajorExceedsContext,
}
