// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed request encoding failures without requested identifiers or output bytes.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum RequestEncodingErrorReason {
    /// The encoded request or an intermediate exceeds the caller/local byte cap.
    #[error("reader request encoding exceeds output limit")]
    OutputTooLarge,
}
