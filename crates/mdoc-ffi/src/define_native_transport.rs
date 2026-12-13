// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// The ABI enums take their discriminants from the Protobuf contract. A
// fieldless `#[repr]` enum converts losslessly to its discriminant, and
// `TryFrom` is unavailable in discriminant expressions and `const fn`.
#![allow(
    clippy::as_conversions,
    reason = "lossless discriminant conversions for ABI enums"
)]

use core::ffi::c_void;
use mdoc_proximity::ProximityTransportError;
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

// Begin schema-owned transport enum declarations.
/// Shared callback outcomes. A completed operation has an explicit nonzero status;
/// an omitted or zero-initialized status cannot report success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum NativeTransportStatus {
    /// No operation outcome was supplied. Native callbacks reject this value.
    Unspecified = rmdoc_proto_codec::v1::NativeTransportStatus::Unspecified as i32,
    /// The operation completed.
    Ok = rmdoc_proto_codec::v1::NativeTransportStatus::Ok as i32,
    /// Receive observed an orderly peer end with no bytes.
    PeerEnd = rmdoc_proto_codec::v1::NativeTransportStatus::PeerEnd as i32,
    /// The platform lacks the selected capability or permission.
    Unavailable = rmdoc_proto_codec::v1::NativeTransportStatus::Unavailable as i32,
    /// The peer or physical connection was lost.
    Disconnected = rmdoc_proto_codec::v1::NativeTransportStatus::Disconnected as i32,
    /// Delivery may have occurred. End the operation without retrying.
    DeliveryUnknown = rmdoc_proto_codec::v1::NativeTransportStatus::DeliveryUnknown as i32,
    /// The owner cancelled the operation.
    Cancelled = rmdoc_proto_codec::v1::NativeTransportStatus::Cancelled as i32,
    /// The operation deadline expired.
    TimedOut = rmdoc_proto_codec::v1::NativeTransportStatus::TimedOut as i32,
    /// Native framing or reassembly failed.
    InvalidMessage = rmdoc_proto_codec::v1::NativeTransportStatus::InvalidMessage as i32,
    /// Closing the native transport failed.
    CloseFailed = rmdoc_proto_codec::v1::NativeTransportStatus::CloseFailed as i32,
}

/// Selected reader role in the peer's advertised GATT service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum NativeBleRole {
    /// No role was selected. A prepared plan never carries this value.
    Unspecified = rmdoc_proto_codec::v1::NativeBleRole::Unspecified as u32,
    /// The reader connects to the mdoc peripheral server.
    CentralClient = rmdoc_proto_codec::v1::NativeBleRole::CentralClient as u32,
    /// The reader advertises the service used by the mdoc central client.
    PeripheralServer = rmdoc_proto_codec::v1::NativeBleRole::PeripheralServer as u32,
}

/// An explicit close action distinguishes cancellation from completed exchanges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum NativeCloseDisposition {
    /// No close action was selected. Native adapters reject this value.
    Unspecified = rmdoc_proto_codec::v1::NativeCloseDisposition::Unspecified as u32,
    /// Release resources after cancellation, failure or incomplete activation.
    Abort = rmdoc_proto_codec::v1::NativeCloseDisposition::Abort as u32,
    /// End an activated channel after a completed exchange.
    Graceful = rmdoc_proto_codec::v1::NativeCloseDisposition::Graceful as u32,
}
// End schema-owned transport enum declarations.

impl NativeTransportStatus {
    /// Return the ABI status code.
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }

    pub(crate) fn result(code: i32) -> Result<(), ProximityTransportError> {
        match code {
            value if value == Self::Ok.code() => Ok(()),
            value if value == Self::Unavailable.code() => Err(ProximityTransportError::Unavailable),
            value if value == Self::Disconnected.code() => {
                Err(ProximityTransportError::Disconnected)
            }
            value if value == Self::DeliveryUnknown.code() => {
                Err(ProximityTransportError::DeliveryUnknown)
            }
            value if value == Self::Cancelled.code() => Err(ProximityTransportError::Cancelled),
            value if value == Self::TimedOut.code() => Err(ProximityTransportError::TimedOut),
            value if value == Self::CloseFailed.code() => Err(ProximityTransportError::CloseFailed),
            _ => Err(ProximityTransportError::InvalidMessage),
        }
    }
}

impl NativeBleRole {
    /// Return the ABI role code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }
}

impl NativeCloseDisposition {
    /// Return the ABI close disposition code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }
}

/// Fixed reasons when adopting a native callback context.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum NativeTransportSetupErrorReason {
    /// The opaque native context is null.
    #[error("missing native transport context")]
    MissingContext,
    /// One or more mandatory callbacks are absent.
    #[error("missing native transport callback")]
    MissingCallback,
}

/// Native controller borrowed only during one synchronous I/O callback.
#[repr(C)]
pub struct NativeOperationControlV1 {
    /// Private context to pass unchanged to `check` on the current worker.
    pub context: *mut c_void,
    /// Returns the schema-owned ready, cancelled, timed-out or unavailable status.
    pub check: unsafe extern "C" fn(*mut c_void) -> i32,
}

// Begin schema-owned transport plan declarations.
/// Selected ISO GATT configuration. UUID bytes use RFC 4122 order. The peripheral
/// server supplies Ident; a central client uses zero bytes for both Ident fields.
/// Native projections preserve field-number order and fixed widths; they are
/// not independently maintained application message definitions.
#[repr(C)]
#[derive(ZeroizeOnDrop)]
pub struct NativeBlePlanV1 {
    /// Reader role selected from the peer's advertised capabilities.
    pub role: u32,
    /// The actual advertised service, in RFC 4122 byte order.
    pub service: [u8; 16],
    /// State characteristic used for Start and End.
    pub state: [u8; 16],
    /// Complete reader messages are fragmented onto this characteristic.
    pub outgoing: [u8; 16],
    /// Messages from the mdoc device are reassembled from this characteristic.
    pub incoming: [u8; 16],
    /// Ident characteristic UUID, present for the peripheral server role.
    pub ident_characteristic: [u8; 16],
    /// Protected transaction routing identifier. Clear any native copy.
    pub ident: [u8; 16],
}

/// Actual peer/native ISO-DEP data-field intersection. Lengths exclude status
/// words. Extended length is exactly zero or one in the native ABI projection.
#[repr(C)]
#[derive(ZeroizeOnDrop)]
pub struct NativeNfcPlanV1 {
    /// Maximum ENVELOPE command data length.
    pub command_data_bytes: u32,
    /// Maximum response data length excluding status words.
    pub response_data_bytes: u32,
    /// Whether the host explicitly supports extended length. Projected as zero or one.
    pub extended_length: u32,
}
// End schema-owned transport plan declarations.

/// Configure a native BLE channel, borrowing the plan for this call.
pub type NativePrepareBleV1 = unsafe extern "C" fn(
    *mut c_void,
    *const NativeBlePlanV1,
    *const NativeOperationControlV1,
) -> i32;
/// Configure a native NFC channel, borrowing the plan for this call.
pub type NativePrepareNfcV1 = unsafe extern "C" fn(
    *mut c_void,
    *const NativeNfcPlanV1,
    *const NativeOperationControlV1,
) -> i32;
/// Activate the configured channel.
pub type NativeOpenV1 = unsafe extern "C" fn(*mut c_void, *const NativeOperationControlV1) -> i32;
/// Send one complete session message. The input bytes are borrowed.
pub type NativeSendV1 =
    unsafe extern "C" fn(*mut c_void, *const u8, usize, *const NativeOperationControlV1) -> i32;
/// Write one complete message to the supplied initialized buffer and set its byte count.
pub type NativeReceiveV1 = unsafe extern "C" fn(
    *mut c_void,
    *mut u8,
    usize,
    *mut usize,
    *const NativeOperationControlV1,
) -> i32;
/// Close with the schema-owned abort or graceful disposition.
pub type NativeCloseV1 = unsafe extern "C" fn(*mut c_void, u32) -> i32;
/// Destroy the context and its resources even after a failed close.
pub type NativeDestroyV1 = unsafe extern "C" fn(*mut c_void);

/// One owned native context and the versioned operations used by the reader.
/// Supply at least one prepare callback and every remaining callback.
#[repr(C)]
pub struct NativeTransportCallbacksV1 {
    /// A live, uniquely owned platform context for the current worker.
    pub context: *mut c_void,
    /// Prepare BLE, or null when unavailable.
    pub prepare_ble: Option<NativePrepareBleV1>,
    /// Prepare NFC, or null when unavailable.
    pub prepare_nfc: Option<NativePrepareNfcV1>,
    /// Activate the prepared channel.
    pub open: Option<NativeOpenV1>,
    /// Send one complete message without automatic retries.
    pub send: Option<NativeSendV1>,
    /// Receive one complete message or a peer end.
    pub receive: Option<NativeReceiveV1>,
    /// Cancel or gracefully terminate and release platform I/O.
    pub close: Option<NativeCloseV1>,
    /// Destroy the platform context.
    pub destroy: Option<NativeDestroyV1>,
}
