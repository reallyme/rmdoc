// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::SensitiveBytes;
use zeroize::ZeroizeOnDrop;

/// Local complete-message resource cap, including establishment key and framing.
pub const MAX_SESSION_MESSAGE_BYTES: usize = mdoc_core::MAX_SESSION_ESTABLISHMENT_ENCODED_BYTES;

/// Fixed native I/O outcomes without platform diagnostics or peer identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProximityTransportError {
    /// Required platform capability or permission is unavailable.
    Unavailable,
    /// The physical channel has been lost; a new engagement is required.
    Disconnected,
    /// Delivery may have occurred; the message must never be retried.
    DeliveryUnknown,
    /// The operation was cancelled by its owner.
    Cancelled,
    /// The trusted operation deadline expired.
    TimedOut,
    /// Native framing, byte limits or message ordering failed.
    InvalidMessage,
    /// Channel release failed; native destruction must still cancel and release handles.
    CloseFailed,
}

/// Trusted control failures checked on both sides of native I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionInterruption {
    /// Explicit cancellation, including platform lifecycle loss.
    Cancelled,
    /// Caller-selected deadline elapsed.
    Deadline,
    /// Trusted monotonic time cannot be obtained.
    ClockUnavailable,
}

/// Injected trusted cancellation/deadline source, with no clock or UI dependency.
pub trait SessionControl {
    /// Native I/O must also enforce this control while blocked, off UI/binder threads.
    /// # Errors
    /// Returns a fixed interruption reason; a post-I/O failure prevents success.
    fn check(&mut self) -> Result<(), SessionInterruption>;
}

/// Channel release instruction; neither variant permits replaying a message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelClose {
    /// After a complete terminal message, finish native protocol termination then disconnect.
    Graceful,
    /// Cancel pending work and disconnect immediately after failure or uncertainty.
    Abort,
}

/// Complete native input after bounded framing and reassembly.
pub enum SessionTransportEvent {
    /// Exactly one complete session-data message in protected storage.
    Message(SensitiveBytes<MAX_SESSION_MESSAGE_BYTES>),
    /// A native termination signal, such as BLE State End.
    /// End interrupting a partial message must instead be InvalidMessage.
    PeerEnd,
}
impl ZeroizeOnDrop for SessionTransportEvent {}
impl core::fmt::Debug for SessionTransportEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionTransportEvent(REDACTED)")
    }
}

/// A single native channel carrying complete ISO session messages.
///
/// Native packages own NDEF/ISO-DEP/GATT, fragmentation, permissions and hardware.
/// For NFC, send may perform the ENVELOPE exchange and protect its pending response
/// until receive takes it. For BLE, receive returns one fully reassembled message.
/// Buffers must never be logged or retained beyond their protected owner. Open
/// starts a fresh activation; close is idempotent. Drop must release/cancel native
/// handles even after a close failure. No adapter may automatically resend after
/// an uncertain send, disconnect or timeout. A new NFC activation needs engagement.
pub trait ProximityTransport: ZeroizeOnDrop {
    /// Activate the selected native channel under the supplied control.
    /// # Errors
    /// Returns fixed native availability/connection/control reasons.
    fn open(&mut self, control: &mut dyn SessionControl) -> Result<(), ProximityTransportError>;
    /// Deliver this complete message once, enforcing control during native I/O.
    /// # Errors
    /// Returns a fixed native reason; partial/uncertain delivery is terminal.
    fn send(
        &mut self,
        message: &[u8],
        control: &mut dyn SessionControl,
    ) -> Result<(), ProximityTransportError>;
    /// Transfer one complete protected received message without native retained copies.
    /// # Errors
    /// Returns fixed framing/limit/control/connection reasons.
    fn receive(
        &mut self,
        control: &mut dyn SessionControl,
    ) -> Result<SessionTransportEvent, ProximityTransportError>;
    /// Terminate and release the channel, preserving cleanup failures as typed metadata.
    /// BLE graceful release sends End only after message transmission has finished.
    /// Release/cancel local handles promptly; do not wait for remote progress or
    /// callbacks. The session checks trusted control again before reporting success.
    /// # Errors
    /// Returns a fixed cleanup reason; Drop must still cancel/release native resources.
    fn close(&mut self, disposition: ChannelClose) -> Result<(), ProximityTransportError>;
}
