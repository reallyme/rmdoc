// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, ItemChildren, MajorType};

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{DeviceKeyInfoErrorReason, IsoEncodingProfile, ReaderError, WireErrorReason};

/// Local encoded key-metadata cap, not an ISO limit.
pub const MAX_KEY_INFO_ENCODED_BYTES: usize = 16_384;
/// Local key-metadata entry cap, not an ISO limit.
pub const MAX_KEY_INFO_ENTRIES: usize = 32;

/// Key-metadata label class; it grants no understood permission or key usage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyInfoLabelKind {
    /// Nonnegative labels are reserved; their values remain uninterpreted.
    Reserved,
    /// Negative labels may carry application-specific information.
    Proprietary,
}

/// Exact unverified KeyInfo metadata, without interpreting proprietary values.
///
/// 2021 9.1.2.4 / DIS 12.3.4 use integer labels and arbitrary values.
/// Integer range/encoding and duplicate keys are handled by the shared codec.
/// Negative labels retain their full CBOR range, including values below i64::MIN.
/// Empty metadata is valid and remains distinct from absent metadata.
///
/// This view cannot outlive its protected owner:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, KeyInfo, ReaderError, SensitiveBytes};
/// fn invalid_metadata() -> Result<KeyInfo<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[0xa0])?;
///     KeyInfo::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct KeyInfo<'a> {
    model: Item<'a>,
    entry_count: usize,
}
impl<'a> KeyInfo<'a> {
    /// Validate metadata shape while preserving arbitrary original values/order.
    ///
    /// # Errors
    /// Returns fixed encoding, map, integer-label or local resource reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let model = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_KEY_INFO_ENCODED_BYTES),
        )?;
        if model.frame().header().major_type() != MajorType::Map {
            return Err(DeviceKeyInfoErrorReason::ExpectedKeyInfoMap.into());
        }
        let count = model
            .frame()
            .header()
            .argument()
            .ok_or(WireErrorReason::ProviderContract)?;
        let entry_count =
            usize::try_from(count).map_err(|_| DeviceKeyInfoErrorReason::TooManyEntries)?;
        if entry_count > MAX_KEY_INFO_ENTRIES {
            return Err(DeviceKeyInfoErrorReason::TooManyEntries.into());
        }
        let view = Self { model, entry_count };
        for entry in view.entries()? {
            entry?;
        }
        Ok(view)
    }
    /// Borrow complete original metadata; no semantic interpretation is implied.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.model.frame().received_bytes()
    }
    /// Return the bounded number of metadata entries.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }
    /// Iterate original label/value spans without copying metadata.
    ///
    /// # Errors
    /// Returns a fixed shared-receipt failure.
    pub fn entries(&self) -> Result<KeyInfoEntries<'a>, ReaderError> {
        Ok(KeyInfoEntries {
            children: self.model.children().map_err(map_codec_error)?,
        })
    }
}

/// One exact unverified integer-label/value pair borrowing its original owner.
///
/// Entry spans cannot outlive their protected metadata owner:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, KeyInfo, KeyInfoEntry, ReaderError, SensitiveBytes};
/// fn invalid_entry() -> Result<Option<KeyInfoEntry<'static>>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[0xa1, 0x20, 0xf6])?;
///     let info = KeyInfo::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)?;
///     info.entries()?.next().transpose()
/// }
/// ```
pub struct KeyInfoEntry<'a> {
    label: &'a [u8],
    value: &'a [u8],
    kind: KeyInfoLabelKind,
}
impl<'a> KeyInfoEntry<'a> {
    /// Borrow the full encoded integer label, without native signed conversion.
    #[must_use]
    pub const fn label_cbor(&self) -> &'a [u8] {
        self.label
    }
    /// Borrow the full opaque encoded value; null and false remain distinct.
    #[must_use]
    pub const fn value_cbor(&self) -> &'a [u8] {
        self.value
    }
    /// Identify reserved versus proprietary labels without interpreting values.
    #[must_use]
    pub const fn label_kind(&self) -> KeyInfoLabelKind {
        self.kind
    }
}

/// Fallible original-order metadata entries, borrowing the received bytes.
pub struct KeyInfoEntries<'a> {
    children: ItemChildren<'a>,
}
impl<'a> Iterator for KeyInfoEntries<'a> {
    type Item = Result<KeyInfoEntry<'a>, ReaderError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|label| {
            let label = label.map_err(map_codec_error)?;
            let kind = match label.frame().header().major_type() {
                MajorType::Unsigned => KeyInfoLabelKind::Reserved,
                MajorType::Negative => KeyInfoLabelKind::Proprietary,
                _ => return Err(DeviceKeyInfoErrorReason::ExpectedIntegerLabel.into()),
            };
            let value = self
                .children
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            Ok(KeyInfoEntry {
                label: label.frame().received_bytes(),
                value: value.frame().received_bytes(),
                kind,
            })
        })
    }
}
impl core::fmt::Debug for KeyInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyInfo(REDACTED)")
    }
}
impl core::fmt::Debug for KeyInfoEntry<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyInfoEntry(REDACTED)")
    }
}
