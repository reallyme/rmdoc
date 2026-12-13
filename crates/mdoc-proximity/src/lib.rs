// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader cipher operations over exact proximity transcripts and protected inputs.
//! Fresh agreement, engagement/reader authentication, transport and document
//! acceptance remain separate prerequisites; encryption alone proves none of them.
//!
//! Standards citations in this crate use `2021 x.y` for ISO/IEC 18013-5:2021 and
//! `DIS x.y` for the ISO/IEC DIS 18013-5 second-edition draft profile.
#![forbid(unsafe_code)]
// Production code uses checked arithmetic and `TryFrom` conversions; tests may
// use plain arithmetic on fixed fixtures.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::as_conversions)
)]
// Reuse integration fixtures in the private unit counter-boundary tests.
extern crate self as mdoc_proximity;
mod advance_session_state;
mod configure_acquired_transport;
mod configure_nfc_reader;
mod connect_transport;
mod decode_encrypted_response;
mod decode_session_response;
mod define_ble;
mod define_ble_error;
mod define_error;
mod define_nfc_error;
mod define_session_error;
mod define_transport_plan_error;
mod define_transport_state;
mod derive_session_keys;
mod encode_session;
mod manage_session;
mod match_selection;
mod parse_nfc_carrier;
mod protect_reader_cipher;
mod select_ble;
mod select_nfc;
mod select_transport;
pub use advance_session_state::{ReaderSessionState, SessionCloseReason, SessionReply};
pub use configure_acquired_transport::{
    AcquisitionPlanErrorReason, NfcHandoverTransport, QrMethodSelection, QrTransport,
    ReaderAcquisition,
};
pub use configure_nfc_reader::NfcReaderPlan;
pub use connect_transport::{
    ChannelClose, MAX_SESSION_MESSAGE_BYTES, ProximityTransport, ProximityTransportError,
    SessionControl, SessionInterruption, SessionTransportEvent,
};
pub use decode_encrypted_response::UnverifiedEncryptedSessionResponse;
pub use decode_session_response::UnverifiedSessionResponse;
pub use define_ble::{
    BleIdentifier, NativeBleCapabilities, NativeBleCarrier, NativeBleUuidSource, ReaderBleRole,
};
pub use define_ble_error::{BleError, BleErrorReason};
pub use define_error::{ProximityError, ProximityErrorReason};
pub use define_nfc_error::{NfcError, NfcErrorReason};
pub use define_session_error::{SessionError, SessionErrorReason};
pub use define_transport_plan_error::{TransportPlanError, TransportPlanErrorReason};
pub use define_transport_state::{CipherCloseReason, ReaderCipherDirection, ReaderCipherState};
pub use manage_session::ReaderSession;
pub use parse_nfc_carrier::{MAX_NFC_CARRIER_BYTES, NfcCarrierConfiguration};
pub use protect_reader_cipher::ReaderSessionCipher;
pub use select_ble::BleGattReaderPlan;
pub use select_nfc::{NativeNfcCapabilities, NfcExchangePlan};
pub use select_transport::{NativeTransportFactory, ReaderTransportPlan};

#[cfg(any(feature = "native", feature = "wasm"))]
mod authenticate_reader_request;
#[cfg(any(feature = "native", feature = "wasm"))]
mod sign_reader_payload;

#[cfg(any(feature = "native", feature = "wasm"))]
pub use authenticate_reader_request::{
    AuthenticatedReaderRequest, ReaderRequestSigner, ReaderRequestSigningError,
};

#[cfg(any(feature = "native", feature = "wasm"))]
mod open_fresh_reader;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use open_fresh_reader::{FreshReaderError, with_fresh_reader_session};
