// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::NfcError;
use thiserror::Error;

/// Fixed selection/binding failures without transport addresses or captured evidence.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum TransportPlanErrorReason {
    /// The selected method/capture does not belong to the actual acquisition.
    #[error("reader transport acquisition mismatch")]
    AcquisitionMismatch,
    /// The selected retrieval entry has no supported NFC interpretation.
    #[error("unsupported reader transport method")]
    UnsupportedMethod,
    /// This actual transcript was constructed from another acquisition context.
    #[error("reader transport transcript mismatch")]
    TranscriptMismatch,
    /// NFC capability/peer intersection failed a fixed domain rule.
    #[error("reader transport NFC plan failed: {0}")]
    Nfc(NfcError),
}

/// Allocation-free domain error for native plan composition.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct TransportPlanError {
    reason: TransportPlanErrorReason,
}
impl TransportPlanError {
    /// Return a fixed reason without formatting native/engagement data.
    #[must_use]
    pub const fn reason(self) -> TransportPlanErrorReason {
        self.reason
    }
}
impl From<TransportPlanErrorReason> for TransportPlanError {
    fn from(reason: TransportPlanErrorReason) -> Self {
        Self { reason }
    }
}
impl From<NfcError> for TransportPlanError {
    fn from(error: NfcError) -> Self {
        TransportPlanErrorReason::Nfc(error).into()
    }
}
