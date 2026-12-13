// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_retrieval_options::{bytes, fields, label, uint};
use crate::validate_iso_cbor::map_codec_error;
use crate::{
    IsoEncodingProfile, ReaderError, RetrievalErrorReason, RetrievalField, WireErrorReason,
};
use codec_cbor::general::Item;

const UUID_BYTES: usize = 16;
const UUID_VARIANT_OFFSET: usize = 8;
const UUID_VARIANT_MASK: u8 = 0xc0;
const UUID_VARIANT_ONE: u8 = 0x80;
const LE_ADDRESS_BYTES: usize = 7;
const LE_ADDRESS_TYPE_OFFSET: usize = 6;

/// Public transport metadata, safe to copy independently of the address bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BleAddressType {
    /// Public Bluetooth address.
    Public,
    /// Random Bluetooth address; subtype/allocation is not validated here.
    Random,
}
/// Exact BLE QR options; no radio capability, identity or session proof.
///
/// 2021 8.3.3.1.1.2 / DIS 11.1.2 bind UUID/address presence to mdoc
/// modes. UUID bytes remain in RFC 4122 order; NFC OOB's byte order is separate.
/// The caller still owns transport choice, platform availability and freshness.
pub struct BleRetrievalOptions<'a> {
    encoded: &'a [u8],
    peripheral: bool,
    central: bool,
    peripheral_uuid: Option<&'a [u8; UUID_BYTES]>,
    central_uuid: Option<&'a [u8; UUID_BYTES]>,
    address: Option<&'a [u8; LE_ADDRESS_BYTES]>,
    address_type: Option<BleAddressType>,
    psm: Option<u64>,
}
fn boolean(item: &Item<'_>, field: RetrievalField) -> Result<bool, ReaderError> {
    item.frame()
        .as_bool()
        .map_err(|_| RetrievalErrorReason::ExpectedBoolean(field).into())
}
fn uuid<'a>(item: &Item<'a>, field: RetrievalField) -> Result<&'a [u8; UUID_BYTES], ReaderError> {
    let value = <&[u8; UUID_BYTES]>::try_from(bytes(item, field)?)
        .map_err(|_| RetrievalErrorReason::InvalidUuid(field))?;
    // ISO explicitly selects RFC 4122 variant 1, independent of UUID version.
    if value
        .get(UUID_VARIANT_OFFSET)
        .ok_or(WireErrorReason::ProviderContract)?
        & UUID_VARIANT_MASK
        != UUID_VARIANT_ONE
    {
        return Err(RetrievalErrorReason::InvalidUuid(field).into());
    }
    Ok(value)
}
impl<'a> BleRetrievalOptions<'a> {
    pub(crate) fn from_item(
        item: Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let mut entries = fields(&item)?;
        let (mut peripheral, mut central) = (None, None);
        let (mut peripheral_uuid, mut central_uuid) = (None, None);
        let (mut address, mut address_type, mut psm) = (None, None, None);
        while let Some(key) = entries.next() {
            let key = label(&key.map_err(map_codec_error)?)?;
            let value = entries
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match key {
                0 => peripheral = Some(boolean(&value, RetrievalField::PeripheralSupport)?),
                1 => central = Some(boolean(&value, RetrievalField::CentralSupport)?),
                10 => peripheral_uuid = Some(uuid(&value, RetrievalField::PeripheralUuid)?),
                11 => central_uuid = Some(uuid(&value, RetrievalField::CentralUuid)?),
                20 => {
                    let value = <&[u8; LE_ADDRESS_BYTES]>::try_from(bytes(
                        &value,
                        RetrievalField::DeviceAddress,
                    )?)
                    .map_err(|_| RetrievalErrorReason::InvalidAddressLength)?;
                    // Bluetooth CSS v11 Part A 1.16.2: uint48 address then boolean
                    // public/random type. Preserve the complete received order.
                    address_type = Some(match value.get(LE_ADDRESS_TYPE_OFFSET) {
                        Some(0) => BleAddressType::Public,
                        Some(1) => BleAddressType::Random,
                        _ => return Err(RetrievalErrorReason::InvalidAddressType.into()),
                    });
                    address = Some(value);
                }
                21 if profile == IsoEncodingProfile::Edition2Draft => {
                    psm = Some(uint(&value, RetrievalField::L2capPsm)?)
                }
                // DIS 8.3 / Annex H reserve unknown uint options for future
                // use. They advertise no understood transport capability.
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => return Err(RetrievalErrorReason::UnexpectedOption.into()),
            }
        }
        let peripheral = peripheral.ok_or(RetrievalErrorReason::MissingOption(
            RetrievalField::PeripheralSupport,
        ))?;
        let central = central.ok_or(RetrievalErrorReason::MissingOption(
            RetrievalField::CentralSupport,
        ))?;
        if peripheral != peripheral_uuid.is_some() {
            return Err(
                RetrievalErrorReason::UuidModeMismatch(RetrievalField::PeripheralUuid).into(),
            );
        }
        if central != central_uuid.is_some() {
            return Err(RetrievalErrorReason::UuidModeMismatch(RetrievalField::CentralUuid).into());
        }
        if !peripheral && address.is_some() {
            return Err(RetrievalErrorReason::AddressModeMismatch.into());
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            peripheral,
            central,
            peripheral_uuid,
            central_uuid,
            address,
            address_type,
            psm,
        })
    }
    /// Borrow the original map, including the exact optional address and PSM.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Return the mdoc's advertised peripheral-server support.
    #[must_use]
    pub const fn supports_mdoc_peripheral_server(&self) -> bool {
        self.peripheral
    }
    /// Return the mdoc's advertised central-client support.
    #[must_use]
    pub const fn supports_mdoc_central_client(&self) -> bool {
        self.central
    }
    /// Borrow the UUID advertised by the mdoc, in RFC 4122 byte order.
    #[must_use]
    pub const fn peripheral_server_uuid(&self) -> Option<&'a [u8; UUID_BYTES]> {
        self.peripheral_uuid
    }
    /// Borrow the UUID the reader would advertise, in RFC 4122 byte order.
    #[must_use]
    pub const fn central_client_uuid(&self) -> Option<&'a [u8; UUID_BYTES]> {
        self.central_uuid
    }
    /// Borrow six address octets followed by the public/random type octet.
    /// Address allocation bits, identity, availability and freshness are unverified.
    #[must_use]
    pub const fn device_address_data(&self) -> Option<&'a [u8; LE_ADDRESS_BYTES]> {
        self.address
    }
    /// Return public/random metadata without copying address bytes.
    #[must_use]
    pub const fn address_type(&self) -> Option<BleAddressType> {
        self.address_type
    }
    /// Return the draft uint hint without asserting a valid/available L2CAP channel.
    /// DIS 11.1.1 separates GATT and L2CAP modes: GATT flags cannot establish
    /// L2CAP support. The transport must validate PSM range and capabilities.
    #[must_use]
    pub const fn unverified_l2cap_psm(&self) -> Option<u64> {
        self.psm
    }
}
impl core::fmt::Debug for BleRetrievalOptions<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BleRetrievalOptions(REDACTED)")
    }
}
