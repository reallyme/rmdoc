// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::match_selection::is_actual_qr_method;
use crate::{
    BleError, BleErrorReason, BleIdentifier, NativeBleCapabilities, NativeBleCarrier,
    NativeBleUuidSource, ReaderBleRole,
};
use mdoc_core::{
    DeviceRetrievalMethod, ProximityEngagementContext, ProximityHandoverMethod, RetrievalOptions,
};
use mdoc_crypto::{HkdfInput, HkdfSha256Provider};
const IDENT_BYTES: usize = 16;
const IDENT_INFO: &[u8] = b"BLEIdent";
const MDOC_STATE: u8 = 1;
const MDOC_CLIENT_TO_SERVER: u8 = 2;
const MDOC_SERVER_TO_CLIENT: u8 = 3;
const READER_STATE: u8 = 5;
const READER_CLIENT_TO_SERVER: u8 = 6;
const READER_SERVER_TO_CLIENT: u8 = 7;
const READER_IDENT: u8 = 8;
enum Source<'a> {
    Qr(&'a DeviceRetrievalMethod<'a>),
    Nfc(&'a NativeBleCarrier<'a>),
}
/// ISO GATT parameters retaining actual acquisition/method inputs.
/// Native code owns scanning/advertising, subscriptions, Start/End, MTU framing and
/// reassembly. This plan proves neither fresh UUID generation nor acquisition trust.
pub struct BleGattReaderPlan<'a> {
    context: &'a ProximityEngagementContext<'a>,
    source: Source<'a>,
    role: ReaderBleRole,
    uuid: &'a [u8; 16],
}
impl<'a> BleGattReaderPlan<'a> {
    /// Select a supported role from the actual QR-advertised collection.
    /// # Errors
    /// Returns fixed acquisition/method/peer/native-role reasons.
    pub fn from_qr(
        context: &'a ProximityEngagementContext<'a>,
        method: &'a DeviceRetrievalMethod<'a>,
        role: ReaderBleRole,
        native: NativeBleCapabilities,
    ) -> Result<Self, BleError> {
        if !is_actual_qr_method(context, method) {
            return Err(BleErrorReason::AcquisitionMismatch.into());
        }
        native.require(role)?;
        let RetrievalOptions::Ble(options) = method.options() else {
            return Err(BleErrorReason::UnsupportedMethod.into());
        };
        let uuid = match role {
            ReaderBleRole::CentralClient => options.peripheral_server_uuid(),
            ReaderBleRole::PeripheralServer => options.central_client_uuid(),
        }
        .ok_or(BleErrorReason::PeerRole)?;
        Ok(Self {
            context,
            source: Source::Qr(method),
            role,
            uuid,
        })
    }
    /// Select native-parsed NFC BLE OOB parameters associated with the actual context.
    /// UUID origin must match static/negotiated handover and the selected GATT role.
    /// Native record/carrier association and transaction UUID freshness remain required.
    /// # Errors
    /// Returns fixed acquisition/native/peer-role or UUID-origin failures.
    pub fn from_native_handover(
        context: &'a ProximityEngagementContext<'a>,
        carrier: &'a NativeBleCarrier<'a>,
        role: ReaderBleRole,
        native: NativeBleCapabilities,
    ) -> Result<Self, BleError> {
        native.require(role)?;
        let expected = match (context.capture().method(), role) {
            (ProximityHandoverMethod::NfcStatic, _)
            | (ProximityHandoverMethod::NfcNegotiated, ReaderBleRole::CentralClient) => {
                NativeBleUuidSource::Select
            }
            (ProximityHandoverMethod::NfcNegotiated, ReaderBleRole::PeripheralServer) => {
                NativeBleUuidSource::Request
            }
            (ProximityHandoverMethod::Qr, _) => {
                return Err(BleErrorReason::AcquisitionMismatch.into());
            }
        };
        if carrier.source != expected {
            return Err(BleErrorReason::UuidSource.into());
        }
        let supported = match role {
            ReaderBleRole::CentralClient => carrier.peripheral,
            ReaderBleRole::PeripheralServer => carrier.central,
        };
        if !supported {
            return Err(BleErrorReason::PeerRole.into());
        }
        Ok(Self {
            context,
            source: Source::Nfc(carrier),
            role,
            uuid: carrier.uuid,
        })
    }
    /// Borrow the actual acquisition context used for this plan and Ident input.
    #[must_use]
    pub const fn context(&self) -> &'a ProximityEngagementContext<'a> {
        self.context
    }
    /// Borrow the actual QR selection when the acquisition used QR.
    #[must_use]
    pub const fn qr_method(&self) -> Option<&'a DeviceRetrievalMethod<'a>> {
        match self.source {
            Source::Qr(method) => Some(method),
            Source::Nfc(_) => None,
        }
    }
    /// Borrow the actual native OOB projection when the acquisition used NFC.
    #[must_use]
    pub const fn native_carrier(&self) -> Option<&'a NativeBleCarrier<'a>> {
        match self.source {
            Source::Nfc(carrier) => Some(carrier),
            Source::Qr(_) => None,
        }
    }
    /// Reader's selected native role.
    #[must_use]
    pub const fn role(&self) -> ReaderBleRole {
        self.role
    }
    /// Borrow service UUID in RFC 4122 byte order; native advertising/scanning owns copies.
    #[must_use]
    pub const fn service_uuid(&self) -> &'a [u8; 16] {
        self.uuid
    }
    /// State characteristic UUID in RFC 4122 byte order.
    #[must_use]
    pub const fn state_characteristic(&self) -> [u8; 16] {
        uuid(match self.role {
            ReaderBleRole::CentralClient => MDOC_STATE,
            ReaderBleRole::PeripheralServer => READER_STATE,
        })
    }
    /// Request-bearing characteristic: reader client writes, reader server notifies.
    #[must_use]
    pub const fn outgoing_characteristic(&self) -> [u8; 16] {
        uuid(match self.role {
            ReaderBleRole::CentralClient => MDOC_CLIENT_TO_SERVER,
            ReaderBleRole::PeripheralServer => READER_SERVER_TO_CLIENT,
        })
    }
    /// Response-bearing characteristic: reader client subscribes, reader server accepts writes.
    #[must_use]
    pub const fn incoming_characteristic(&self) -> [u8; 16] {
        uuid(match self.role {
            ReaderBleRole::CentralClient => MDOC_SERVER_TO_CLIENT,
            ReaderBleRole::PeripheralServer => READER_CLIENT_TO_SERVER,
        })
    }
    /// Ident is exposed only when this reader hosts the GATT server.
    #[must_use]
    pub const fn ident_characteristic(&self) -> Option<[u8; 16]> {
        match self.role {
            ReaderBleRole::CentralClient => None,
            ReaderBleRole::PeripheralServer => Some(uuid(READER_IDENT)),
        }
    }
    /// Derive protected routing Ident using existing shared HKDF, not an authentication key.
    /// # Errors
    /// Returns IdentNotRequired or a fixed shared input/KDF provider failure.
    pub fn derive_ident(&self, hkdf: &impl HkdfSha256Provider) -> Result<BleIdentifier, BleError> {
        if self.role != ReaderBleRole::PeripheralServer {
            return Err(BleErrorReason::IdentNotRequired.into());
        }
        // 2021 8.3.3.1.1.3 / DIS 11.1.3.1 bind the complete received wrapper,
        // not a decoded/re-encoded COSE map. Salt is absent and info has no terminator.
        let input = HkdfInput::from_slice(
            self.context
                .engagement()
                .security()
                .e_device_key_bytes()
                .as_encoded(),
        )?;
        Ok(BleIdentifier(hkdf.derive_hkdf_sha256::<IDENT_BYTES>(
            &input, None, IDENT_INFO,
        )?))
    }
}
// 2021 8.3.3.1.1.4 / DIS 11.1.3.2 select role-specific characteristic numbers.
const fn uuid(number: u8) -> [u8; 16] {
    [
        0, 0, 0, number, 0xa1, 0x23, 0x48, 0xce, 0x89, 0x6b, 0x4c, 0x76, 0x97, 0x33, 0x73, 0xe6,
    ]
}
impl core::fmt::Debug for BleGattReaderPlan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BleGattReaderPlan(REDACTED)")
    }
}
