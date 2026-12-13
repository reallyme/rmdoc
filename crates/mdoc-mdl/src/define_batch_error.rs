// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ProfileError, ProfileErrorReason};
use thiserror::Error;

/// Fixed batch-evaluation failures, without credential or dependency text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum BatchAcceptanceErrorReason {
    /// Both application-policy choices must be explicitly supported.
    #[error("mDL batch policy is unspecified or unsupported")]
    InvalidPolicy,
    /// Each original association needs its exact profile and evaluation snapshot.
    #[error("mDL batch profile association mismatch")]
    ProfileSetMismatch,
    /// The explicit local semantic-work budget was exhausted.
    #[error("mDL batch evaluation resource limit exceeded")]
    ResourceLimit,
}
impl From<BatchAcceptanceErrorReason> for ProfileError {
    fn from(reason: BatchAcceptanceErrorReason) -> Self {
        ProfileErrorReason::BatchAcceptance(reason).into()
    }
}
