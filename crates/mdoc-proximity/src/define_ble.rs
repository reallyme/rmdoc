// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{BleError, BleErrorReason};
use mdoc_crypto::SecretBytes;
use secrecy::ExposeSecret;
use zeroize::ZeroizeOnDrop;

const NIL_BLE_SERVICE_UUID: [u8; 16] = [0; 16];

/// Reader's native GATT role; the mdoc must advertise the opposite role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderBleRole {
    /// Reader connects as the GATT client to an advertising mdoc server.
    CentralClient,
    /// Reader advertises the GATT server and accepts an mdoc client.
    PeripheralServer,
}
/// Native role availability; deployment/platform checks remain with the adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeBleCapabilities {
    central: bool,
    peripheral: bool,
}
impl NativeBleCapabilities {
    /// Record explicitly checked native capabilities; neither is assumed available.
    #[must_use]
    pub const fn new(central_client: bool, peripheral_server: bool) -> Self {
        Self {
            central: central_client,
            peripheral: peripheral_server,
        }
    }
    pub(crate) fn require(self, role: ReaderBleRole) -> Result<(), BleError> {
        if match role {
            ReaderBleRole::CentralClient => self.central,
            ReaderBleRole::PeripheralServer => self.peripheral,
        } {
            Ok(())
        } else {
            Err(BleErrorReason::NativeRole.into())
        }
    }
}
/// Actual handover message from which the trusted native parser obtained a UUID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeBleUuidSource {
    /// UUID carried in the captured Handover Select.
    Select,
    /// UUID carried in this reader's captured negotiated Handover Request.
    Request,
}
/// Native-parsed OOB projection. Generic NDEF/AD decoding and UUID little-endian
/// conversion remain native. The projection must refer to the actual captured
/// messages and selected carrier; this constructor cannot establish that provenance.
pub struct NativeBleCarrier<'a> {
    pub(crate) peripheral: bool,
    pub(crate) central: bool,
    pub(crate) uuid: &'a [u8; 16],
    pub(crate) source: NativeBleUuidSource,
}
impl<'a> NativeBleCarrier<'a> {
    /// Accept the NFC carrier's 16-octet Bluetooth service UUID in network byte order.
    /// # Errors
    /// Returns a fixed reason for a nil service UUID or absent peer roles.
    pub fn new(
        mdoc_peripheral_server: bool,
        mdoc_central_client: bool,
        uuid: &'a [u8; 16],
        source: NativeBleUuidSource,
    ) -> Result<Self, BleError> {
        if !mdoc_peripheral_server && !mdoc_central_client {
            return Err(BleErrorReason::PeerRole.into());
        }
        // ISO/IEC 18013-5:2021 8.3.3.1.1.2 and DIS 11.1.2 use the
        // Bluetooth OOB service list for NFC. GATT discovery uses those
        // exact octets after native conversion to network byte order.
        // The nil value cannot identify a unique transaction service.
        if *uuid == NIL_BLE_SERVICE_UUID {
            return Err(BleErrorReason::ServiceUuid.into());
        }
        Ok(Self {
            peripheral: mdoc_peripheral_server,
            central: mdoc_central_client,
            uuid,
            source,
        })
    }
}
impl core::fmt::Debug for NativeBleCarrier<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NativeBleCarrier(REDACTED)")
    }
}
/// Protected transaction-routing identifier, not holder/reader authentication.
pub struct BleIdentifier(pub(crate) SecretBytes<16>);
impl ZeroizeOnDrop for BleIdentifier {}
impl BleIdentifier {
    /// Borrow 16 routing bytes for the native Ident characteristic; clear foreign copies.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
impl core::fmt::Debug for BleIdentifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BleIdentifier(REDACTED)")
    }
}
