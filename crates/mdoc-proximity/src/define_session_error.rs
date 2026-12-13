// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ProximityError, ProximityTransportError, SessionInterruption, TransportPlanError};
use mdoc_core::ReaderError;
use thiserror::Error;

/// Stable, allocation-free protocol failure without native or payload diagnostics.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum SessionErrorReason {
    /// The selected actual transport/acquisition does not bind to this transcript.
    #[error("reader session transport plan failed: {0}")]
    Plan(TransportPlanError),
    /// The session has already terminated or an operation was interrupted.
    #[error("reader session is closed")]
    Closed,
    /// Parsed message or encoding-profile requirements failed.
    #[error("reader session wire model failed: {0}")]
    Wire(ReaderError),
    /// Authenticated response plaintext failed its complete wire/profile/version boundary.
    #[error("reader document response failed: {0}")]
    Response(ReaderError),
    /// A protected cipher operation failed.
    #[error("reader session cryptography failed: {0}")]
    Cipher(ProximityError),
    /// The trusted operation control interrupted work.
    #[error("reader session interrupted: {0:?}")]
    Interrupted(SessionInterruption),
    /// A native operation failed without exposing native error text.
    #[error("reader session transport failed: {0:?}")]
    Transport(ProximityTransportError),
    /// The status has no supported meaning; local policy terminates conservatively.
    #[error("unrecognized reader session status")]
    UnrecognizedStatus,
    /// Bounded message encoding could not reserve storage.
    #[error("reader session allocation failed")]
    AllocationFailed,
    /// Complete wire framing exceeds the local message limit.
    #[error("reader session message exceeds limit")]
    MessageTooLarge,
    /// The injected codec contradicted the domain encoding contract.
    #[error("reader session encoding failed")]
    EncodingFailed,
}

/// Protocol reason plus a separately retained channel-cleanup failure.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct SessionError {
    reason: SessionErrorReason,
    cleanup: Option<ProximityTransportError>,
}
impl SessionError {
    /// Return the primary reason without formatting dependency/native data.
    #[must_use]
    pub const fn reason(self) -> SessionErrorReason {
        self.reason
    }
    /// Return a failed cleanup independently from the primary failure.
    #[must_use]
    pub const fn cleanup_error(self) -> Option<ProximityTransportError> {
        self.cleanup
    }
    pub(crate) fn with_cleanup(mut self, cleanup: Option<ProximityTransportError>) -> Self {
        self.cleanup = cleanup;
        self
    }
}
impl From<SessionErrorReason> for SessionError {
    fn from(reason: SessionErrorReason) -> Self {
        Self {
            reason,
            cleanup: None,
        }
    }
}
impl From<ProximityError> for SessionError {
    fn from(error: ProximityError) -> Self {
        SessionErrorReason::Cipher(error).into()
    }
}
impl From<ReaderError> for SessionError {
    fn from(error: ReaderError) -> Self {
        SessionErrorReason::Wire(error).into()
    }
}
impl From<SessionInterruption> for SessionError {
    fn from(error: SessionInterruption) -> Self {
        SessionErrorReason::Interrupted(error).into()
    }
}
impl From<ProximityTransportError> for SessionError {
    fn from(error: ProximityTransportError) -> Self {
        SessionErrorReason::Transport(error).into()
    }
}
impl From<TransportPlanError> for SessionError {
    fn from(error: TransportPlanError) -> Self {
        SessionErrorReason::Plan(error).into()
    }
}
