// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::MajorType;

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    DeviceKeyInfoErrorReason, IsoEncodingProfile, KeyAuthorizations, KeyInfo, ReaderError,
    WireErrorReason,
};

/// Local encoded device-key container cap, not an ISO limit.
pub const MAX_DEVICE_KEY_INFO_ENCODED_BYTES: usize = 65_536;

/// Exact ISO DeviceKeyInfo container with an explicitly unverified key.
///
/// 2021 9.1.2.4 / DIS 12.3.4 associate a mandatory key with optional
/// authorizations and metadata. This type checks the ISO container and the key's
/// untagged-map envelope only. It does not validate a COSE_Key, exclude private
/// key material, select a curve/usage/compression policy or authenticate an MSO.
/// Callers must pass the original key bytes through the shared COSE validation
/// boundary before any cryptographic use. Reader/device roles stay in ISO policy.
///
/// The container cannot escape its protected input owner:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, ReaderError, SensitiveBytes, UnverifiedDeviceKeyInfo};
/// fn invalid_info() -> Result<UnverifiedDeviceKeyInfo<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedDeviceKeyInfo::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct UnverifiedDeviceKeyInfo<'a> {
    encoded: &'a [u8],
    device_key: &'a [u8],
    authorizations: Option<KeyAuthorizations<'a>>,
    metadata: Option<KeyInfo<'a>>,
    profile: IsoEncodingProfile,
}
impl<'a> UnverifiedDeviceKeyInfo<'a> {
    /// Validate exact ISO fields, preserving the unverified key and optional data.
    ///
    /// Draft RFU fields receive generic validation and stay in the original
    /// container. They do not supply a key or authorization. Owned identifying
    /// data is never copied; destruction remains with the protected input owner.
    ///
    /// # Errors
    /// Returns fixed encoding, field, nested-policy/metadata or resource reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let model = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_DEVICE_KEY_INFO_ENCODED_BYTES),
        )?;
        if model.frame().header().major_type() != MajorType::Map {
            return Err(DeviceKeyInfoErrorReason::ExpectedMap.into());
        }
        let mut device_key = None;
        let mut authorizations = None;
        let mut metadata = None;
        let mut fields = model.children().map_err(map_codec_error)?;
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| DeviceKeyInfoErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            let bytes = value.frame().received_bytes();
            match name {
                "deviceKey" => {
                    if value.frame().header().major_type() != MajorType::Map {
                        return Err(DeviceKeyInfoErrorReason::ExpectedDeviceKeyMap.into());
                    }
                    device_key = Some(bytes);
                }
                "keyAuthorizations" => {
                    authorizations = Some(KeyAuthorizations::parse::<MAX_ENCODED_BYTES>(
                        bytes, profile,
                    )?);
                }
                "keyInfo" => metadata = Some(KeyInfo::parse::<MAX_ENCODED_BYTES>(bytes, profile)?),
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => return Err(DeviceKeyInfoErrorReason::UnexpectedField.into()),
            }
        }
        Ok(Self {
            encoded,
            device_key: device_key.ok_or(DeviceKeyInfoErrorReason::MissingDeviceKey)?,
            authorizations,
            metadata,
            profile,
        })
    }
    /// Borrow the complete original container, including ignored draft RFU fields.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the unverified key map; this is never proof of usable public material.
    #[must_use]
    pub const fn unverified_device_key_cbor(&self) -> &'a [u8] {
        self.device_key
    }
    /// Borrow the exact optional parsed policy associated with this container.
    #[must_use]
    pub const fn key_authorizations(&self) -> Option<&KeyAuthorizations<'a>> {
        self.authorizations.as_ref()
    }
    /// Borrow exact optional metadata, preserving present-empty versus absent.
    #[must_use]
    pub const fn key_info(&self) -> Option<&KeyInfo<'a>> {
        self.metadata.as_ref()
    }
    /// Return the explicit received encoding target.
    #[must_use]
    pub const fn encoding_profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}
impl core::fmt::Debug for UnverifiedDeviceKeyInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedDeviceKeyInfo(REDACTED)")
    }
}
