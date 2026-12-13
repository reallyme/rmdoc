// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed test failures that never retain or format the triggering input.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum InvariantReason {
    /// The oracle's own fixed input schema was inconsistent.
    #[error("invalid fuzz oracle schema")]
    InvalidSchema,
    /// An operation accepted input beyond the selected local bound.
    #[error("fuzz byte limit invariant failed")]
    ByteLimit,
    /// Bytes were changed or a returned range differed from its original owner.
    #[error("fuzz byte preservation invariant failed")]
    BytePreservation,
    /// An expected stable failure reason changed.
    #[error("fuzz rejection reason invariant failed")]
    RejectionReason,
    /// A protected allocation changed address during ownership transfer.
    #[error("fuzz allocation handoff invariant failed")]
    AllocationHandoff,
    /// Explicit clearing left logical contents accessible.
    #[error("fuzz explicit cleanup invariant failed")]
    Cleanup,
    /// Accepted base64url did not preserve the canonical input representation.
    #[error("fuzz base64url canonical representation invariant failed")]
    CanonicalEncoding,
    /// A normalized validated point could not be parsed unchanged.
    #[error("fuzz validated point invariant failed")]
    ValidatedPoint,
    /// Scalar-one agreement did not preserve the validated finite x-coordinate.
    #[error("fuzz agreement secret invariant failed")]
    AgreementSecret,
    /// A primitive operation failed outside its declared input failure domain.
    #[error("fuzz provider failure domain invariant failed")]
    ProviderFailure,
    /// Borrowed version or numeric major-order checks disagreed.
    #[error("fuzz version boundary invariant failed")]
    VersionBoundary,
}

/// Allocation-free test error exposing only a stable invariant reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("{reason}")]
pub struct InvariantError {
    reason: InvariantReason,
}

impl InvariantError {
    /// Borrow the fixed failure classification without input diagnostics.
    #[must_use]
    pub const fn reason(self) -> InvariantReason {
        self.reason
    }
}

impl From<InvariantReason> for InvariantError {
    fn from(reason: InvariantReason) -> Self {
        Self { reason }
    }
}
