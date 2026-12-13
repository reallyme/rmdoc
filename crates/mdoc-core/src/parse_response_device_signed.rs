// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    DeviceNameSpacesBytes, IsoEncodingProfile, ReaderError, ResponseField, ResponseWireErrorReason,
    WireErrorReason,
};
use codec_cbor::general::{Item, MajorType};

/// Received device authentication choice, without algorithm or proof validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceAuthenticationKind {
    /// A detached deviceSignature array was selected.
    Signature,
    /// A detached deviceMac array was selected.
    Mac,
}
/// Exact device authentication choice retaining its opaque unverified COSE array.
pub struct UnverifiedResponseDeviceAuth<'a> {
    encoded: &'a [u8],
    array: &'a [u8],
    kind: DeviceAuthenticationKind,
}
impl<'a> UnverifiedResponseDeviceAuth<'a> {
    fn from_validated_item(
        model: Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        if model.frame().header().major_type() != MajorType::Map {
            return Err(ResponseWireErrorReason::ExpectedMap(ResponseField::DeviceAuth).into());
        }
        let mut fields = model.children().map_err(map_codec_error)?;
        let mut selected = None;
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| ResponseWireErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            let (kind, field) = match name {
                "deviceSignature" => (
                    DeviceAuthenticationKind::Signature,
                    ResponseField::DeviceSignature,
                ),
                "deviceMac" => (DeviceAuthenticationKind::Mac, ResponseField::DeviceMac),
                _ if profile == IsoEncodingProfile::Edition2Draft => continue,
                _ => {
                    return Err(ResponseWireErrorReason::UnexpectedField(
                        ResponseField::DeviceAuth,
                    )
                    .into());
                }
            };
            if selected.is_some() {
                return Err(ResponseWireErrorReason::InvalidDeviceAuthChoice.into());
            }
            if value.frame().header().major_type() != MajorType::Array {
                return Err(ResponseWireErrorReason::ExpectedArray(field).into());
            }
            selected = Some((kind, value.frame().received_bytes()));
        }
        let (kind, array) = selected.ok_or(ResponseWireErrorReason::InvalidDeviceAuthChoice)?;
        Ok(Self {
            encoded: model.frame().received_bytes(),
            array,
            kind,
        })
    }
    /// Borrow the exact choice map, including ignored draft RFU fields.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the opaque selected array; COSE semantics remain unchecked.
    #[must_use]
    pub const fn unverified_cose_array(&self) -> &'a [u8] {
        self.array
    }
    /// Return the received mechanism, not a successful authentication outcome.
    #[must_use]
    pub const fn kind(&self) -> DeviceAuthenticationKind {
        self.kind
    }
}

/// Exact device container with mandatory namespaces and one unverified auth choice.
///
/// 2021 8.3.2.1.2.2 / DIS 10.3.3 require device namespaces even when
/// their embedded map is empty. Shared COSE decoding/verification, transcript/key
/// binding and MSO authorizations remain required before device acceptance.
pub struct UnverifiedResponseDeviceSigned<'a> {
    encoded: &'a [u8],
    namespaces: DeviceNameSpacesBytes<'a>,
    auth: UnverifiedResponseDeviceAuth<'a>,
}
impl<'a> UnverifiedResponseDeviceSigned<'a> {
    pub(crate) fn from_validated_item<const MAX: usize>(
        model: Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        if model.frame().header().major_type() != MajorType::Map {
            return Err(ResponseWireErrorReason::ExpectedMap(ResponseField::DeviceSigned).into());
        }
        let mut fields = model.children().map_err(map_codec_error)?;
        let mut namespaces = None;
        let mut auth = None;
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| ResponseWireErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match name {
                "nameSpaces" => {
                    namespaces = Some(DeviceNameSpacesBytes::parse::<MAX>(
                        value.frame().received_bytes(),
                        profile,
                    )?)
                }
                "deviceAuth" => {
                    auth = Some(UnverifiedResponseDeviceAuth::from_validated_item(
                        value, profile,
                    )?)
                }
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => {
                    return Err(ResponseWireErrorReason::UnexpectedField(
                        ResponseField::DeviceSigned,
                    )
                    .into());
                }
            }
        }
        Ok(Self {
            encoded: model.frame().received_bytes(),
            namespaces: namespaces.ok_or(ResponseWireErrorReason::MissingField(
                ResponseField::NameSpaces,
            ))?,
            auth: auth.ok_or(ResponseWireErrorReason::MissingField(
                ResponseField::DeviceAuth,
            ))?,
        })
    }
    /// Borrow the complete original device container.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow mandatory exact device namespace bytes and their parsed values.
    #[must_use]
    pub const fn namespaces(&self) -> &DeviceNameSpacesBytes<'a> {
        &self.namespaces
    }
    /// Borrow the exact unverified authentication choice.
    #[must_use]
    pub const fn authentication(&self) -> &UnverifiedResponseDeviceAuth<'a> {
        &self.auth
    }
}
impl core::fmt::Debug for UnverifiedResponseDeviceAuth<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedResponseDeviceAuth(REDACTED)")
    }
}
impl core::fmt::Debug for UnverifiedResponseDeviceSigned<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedResponseDeviceSigned(REDACTED)")
    }
}
