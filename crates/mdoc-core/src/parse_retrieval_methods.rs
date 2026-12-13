// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_retrieval_options::uint;
use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    BleRetrievalOptions, ErrorReason, IsoEncodingProfile, NfcRetrievalOptions, ReaderError,
    RetrievalErrorReason, RetrievalField, WireErrorReason,
};
use codec_cbor::general::{Item, ItemChildren, MajorType};

/// Local collection byte cap, not an ISO limit.
pub const MAX_RETRIEVAL_METHODS_ENCODED_BYTES: usize = 65_536;
/// Local count cap, not an ISO limit.
pub const MAX_RETRIEVAL_METHODS: usize = 32;
const NFC_TYPE: u64 = 1;
const BLE_TYPE: u64 = 2;
const WIFI_AWARE_TYPE: u64 = 3;
const SUPPORTED_METHOD_VERSION: u64 = 1;

/// Explicit reasons why raw options cannot be used by this implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnsupportedRetrievalReason {
    /// Method type is reserved and has no implemented semantics.
    ReservedType,
    /// Recognized method type has an unimplemented version.
    Version,
    /// Wi-Fi Aware is recognized but its option/transport implementation is absent.
    WifiAware,
}
/// Interpreted supported options or an explicit unsupported disposition.
/// Unsupported options still receive shared CBOR validation and remain in the
/// method's original span; they must never be selected as an implemented transport.
#[derive(Debug)]
pub enum RetrievalOptions<'a> {
    /// Version-one NFC options with APDU data-length bounds.
    Nfc(NfcRetrievalOptions<'a>),
    /// Version-one BLE options with mode/UUID/address relationships.
    Ble(BleRetrievalOptions<'a>),
    /// No supported interpretation of the exact options.
    Unsupported(UnsupportedRetrievalReason),
}
/// Exact nonempty DeviceRetrievalMethods collection; no acquired engagement proof.
///
/// 2021 8.2.1.1/8.2.2.3 / DIS 9.1/9.3 define ordered method triples.
/// 2021 repetitions remain separate positions; DIS 9.1 forbids a repeated
/// type/version pair. No preferred/usable transport is inferred.
/// Outer QR-required/NFC-forbidden presence checks belong to engagement context.
/// Input destruction stays with its protected owner:
/// ```compile_fail
/// use mdoc_core::{DeviceRetrievalMethods, IsoEncodingProfile, ReaderError, SensitiveBytes};
/// fn invalid_collection() -> Result<DeviceRetrievalMethods<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     DeviceRetrievalMethods::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct DeviceRetrievalMethods<'a> {
    item: Item<'a>,
    count: usize,
    profile: IsoEncodingProfile,
}
impl<'a> DeviceRetrievalMethods<'a> {
    /// Validate the collection and every implemented method before returning it.
    /// Draft NFC/BLE maps retain unknown unsigned RFU options; 2021 maps are closed.
    /// Unknown type/version and Wi-Fi Aware remain explicitly unsupported.
    ///
    /// # Errors
    /// Returns fixed encoding, shape, option-relationship and resource failures.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_ENCODED_BYTES.min(MAX_RETRIEVAL_METHODS_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let item = validate_model(encoded, profile, ceiling)?;
        let header = item.frame().header();
        if header.major_type() != MajorType::Array {
            return Err(RetrievalErrorReason::ExpectedArray.into());
        }
        let count = usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
            .map_err(|_| RetrievalErrorReason::TooManyMethods)?;
        if count == 0 {
            return Err(RetrievalErrorReason::EmptyMethods.into());
        }
        if count > MAX_RETRIEVAL_METHODS {
            return Err(RetrievalErrorReason::TooManyMethods.into());
        }
        let view = Self {
            item,
            count,
            profile,
        };
        for method in view.methods()? {
            let method = method?;
            if profile == IsoEncodingProfile::Edition2Draft {
                // DIS 9.1 applies to all method pairs, including unsupported
                // types/versions. A second unknown entry is still a duplicate.
                for previous in view.methods()? {
                    let previous = previous?;
                    if previous.position() >= method.position() {
                        break;
                    }
                    if previous.method_type_code() == method.method_type_code()
                        && previous.version_code() == method.version_code()
                    {
                        return Err(RetrievalErrorReason::DuplicateMethod.into());
                    }
                }
            }
        }
        Ok(view)
    }
    /// Borrow the complete received collection.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.item.frame().received_bytes()
    }
    /// Return the checked count, including unsupported and repeated entries.
    #[must_use]
    pub const fn method_count(&self) -> usize {
        self.count
    }
    /// Return the explicit received encoding profile.
    #[must_use]
    pub const fn encoding_profile(&self) -> IsoEncodingProfile {
        self.profile
    }
    /// Iterate while retaining this actual collection as the parent.
    ///
    /// # Errors
    /// Returns fixed shared-provider contract failures.
    pub fn methods(&self) -> Result<RetrievalMethods<'_>, ReaderError> {
        Ok(RetrievalMethods {
            parent: self,
            children: self.item.children().map_err(map_codec_error)?,
            next: 0,
        })
    }
}
/// Exact method view tied to its actual collection and derived array position.
///
/// A method cannot escape its parent:
/// ```compile_fail
/// use mdoc_core::{
///     DeviceRetrievalMethod, DeviceRetrievalMethods, IsoEncodingProfile, ReaderError,
/// };
/// fn invalid_method<'a>(input: &'a [u8]) -> Result<DeviceRetrievalMethod<'a>, ReaderError> {
///     let methods = DeviceRetrievalMethods::parse::<1024>(input, IsoEncodingProfile::Iso2021)?;
///     methods
///         .methods()?
///         .next()
///         .ok_or(mdoc_core::ErrorReason::InputTooLarge)?
/// }
/// ```
pub struct DeviceRetrievalMethod<'a> {
    parent: &'a DeviceRetrievalMethods<'a>,
    position: usize,
    encoded: &'a [u8],
    method_type: u64,
    version: u64,
    options_cbor: &'a [u8],
    options: RetrievalOptions<'a>,
}
impl<'a> DeviceRetrievalMethod<'a> {
    fn from_item(
        item: Item<'a>,
        parent: &'a DeviceRetrievalMethods<'a>,
        position: usize,
    ) -> Result<Self, ReaderError> {
        let header = item.frame().header();
        if header.major_type() != MajorType::Array {
            return Err(RetrievalErrorReason::ExpectedArray.into());
        }
        if header.argument() != Some(3) {
            return Err(RetrievalErrorReason::MethodArity.into());
        }
        let mut children = item.children().map_err(map_codec_error)?;
        let method_type = children
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let method_type = uint(&method_type, RetrievalField::MethodType)?;
        let version = children
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let version = uint(&version, RetrievalField::Version)?;
        let raw = children
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let options_cbor = raw.frame().received_bytes();
        let options = match method_type {
            NFC_TYPE | BLE_TYPE | WIFI_AWARE_TYPE if version != SUPPORTED_METHOD_VERSION => {
                RetrievalOptions::Unsupported(UnsupportedRetrievalReason::Version)
            }
            NFC_TYPE => RetrievalOptions::Nfc(NfcRetrievalOptions::from_item(raw, parent.profile)?),
            BLE_TYPE => RetrievalOptions::Ble(BleRetrievalOptions::from_item(raw, parent.profile)?),
            WIFI_AWARE_TYPE => RetrievalOptions::Unsupported(UnsupportedRetrievalReason::WifiAware),
            _ => RetrievalOptions::Unsupported(UnsupportedRetrievalReason::ReservedType),
        };
        Ok(Self {
            parent,
            position,
            encoded: item.frame().received_bytes(),
            method_type,
            version,
            options_cbor,
            options,
        })
    }
    /// Borrow the actual parent collection.
    #[must_use]
    pub const fn collection(&self) -> &'a DeviceRetrievalMethods<'a> {
        self.parent
    }
    /// Return the derived array position; this is not a transport preference.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }
    /// Borrow the exact three-element array.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Return the complete unsigned method code.
    #[must_use]
    pub const fn method_type_code(&self) -> u64 {
        self.method_type
    }
    /// Return the complete unsigned method version code.
    #[must_use]
    pub const fn version_code(&self) -> u64 {
        self.version
    }
    /// Borrow the exact options item, including explicitly unsupported options.
    #[must_use]
    pub const fn options_cbor(&self) -> &'a [u8] {
        self.options_cbor
    }
    /// Borrow the supported interpretation or explicit unsupported disposition.
    #[must_use]
    pub const fn options(&self) -> &RetrievalOptions<'a> {
        &self.options
    }
}
/// Fallible borrowed method iterator; all entries were checked during parsing.
pub struct RetrievalMethods<'a> {
    parent: &'a DeviceRetrievalMethods<'a>,
    children: ItemChildren<'a>,
    next: usize,
}
impl<'a> Iterator for RetrievalMethods<'a> {
    type Item = Result<DeviceRetrievalMethod<'a>, ReaderError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|item| {
            let position = self.next;
            self.next = self
                .next
                .checked_add(1)
                .ok_or(ErrorReason::LengthOverflow)?;
            DeviceRetrievalMethod::from_item(item.map_err(map_codec_error)?, self.parent, position)
        })
    }
}
impl core::fmt::Debug for DeviceRetrievalMethods<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeviceRetrievalMethods(REDACTED)")
    }
}
impl core::fmt::Debug for DeviceRetrievalMethod<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeviceRetrievalMethod(REDACTED)")
    }
}
