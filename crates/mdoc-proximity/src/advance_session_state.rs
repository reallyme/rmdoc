// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::SessionStatusKind;
use mdoc_crypto::Plaintext;
use zeroize::ZeroizeOnDrop;

/// Public protocol phase, without exposing counters or message contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderSessionState {
    /// A channel is open; the first request will carry the reader key.
    ReadyToEstablish,
    /// A SessionData message was received; send another request or finish.
    ReadyToRespond,
    /// Keys and channel ownership have been released.
    Closed(SessionCloseReason),
}
/// Terminal protocol disposition, independent of document acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionCloseReason {
    /// Local termination was completed.
    LocalTermination,
    /// A peer status ended this exchange; status is not cryptographically authenticated.
    PeerStatus(SessionStatusKind),
    /// A native termination command ended the channel without authenticating identity.
    PeerTransportEnd,
    /// A protocol, control, transport or provider failure made the channel unusable.
    Failure,
    /// An injected operation unwound before a fallible result could be recorded.
    Interrupted,
}
/// A received optional authenticated plaintext and untrusted control disposition.
/// No issuer/device identity or plaintext schema has been verified by this layer.
pub struct SessionReply {
    pub(crate) plaintext: Option<Plaintext>,
    pub(crate) status: Option<SessionStatusKind>,
    pub(crate) transport_ended: bool,
}
impl ZeroizeOnDrop for SessionReply {}
impl SessionReply {
    /// Borrow protected AEAD-authenticated bytes without claiming a valid DeviceResponse.
    #[must_use]
    pub const fn plaintext(&self) -> Option<&Plaintext> {
        self.plaintext.as_ref()
    }
    /// Return optional unauthenticated control metadata, never an acceptance decision.
    #[must_use]
    pub const fn peer_status(&self) -> Option<SessionStatusKind> {
        self.status
    }
    /// Return whether a native peer termination signal ended the channel.
    #[must_use]
    pub const fn peer_transport_ended(&self) -> bool {
        self.transport_ended
    }
}
impl core::fmt::Debug for SessionReply {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionReply(REDACTED)")
    }
}
