// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed authentication-input encoding failures, without transcript or identity data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DeviceAuthenticationErrorReason {
    /// The supplied document and caller-selected transcript use different ISO targets.
    #[error("device authentication input profile mismatch")]
    ProfileMismatch,
    /// The document has a different encryption or transcript context.
    #[error("device authentication context mismatch")]
    ContextMismatch,
    /// The complete protected output exceeds the explicitly selected local ceiling.
    #[error("device authentication input exceeds output limit")]
    OutputTooLarge,
}
