// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    IsoEncodingProfile, MAX_MSO_ENCODED_BYTES, MsoErrorReason, MsoField, ReaderError,
    UnverifiedIdentifierListReference, UnverifiedStatusListReference, WireErrorReason,
};
use codec_cbor::general::{Item, MajorType};
use zeroize::ZeroizeOnDrop;

/// Exact draft MSO status-reference map, without revocation or trust evidence.
///
/// DIS 12.3.4 /12.3.6 makes reader use of status information optional. An empty
/// or future-only map is wire-valid and supplies no understood status reference.
/// Certificate status and MSO administrative status remain separate decisions.
///
/// A view cannot escape its protected original owner:
/// ```compile_fail
/// use mdoc_core::{ReaderError, SensitiveBytes, UnverifiedMsoStatus};
/// fn invalid_status() -> Result<UnverifiedMsoStatus<'static>, ReaderError> {
///     let owner = SensitiveBytes::<16>::copy_from_slice(b"\xa0")?;
///     UnverifiedMsoStatus::parse::<16>(owner.as_slice())
/// }
/// ```
pub struct UnverifiedMsoStatus<'a> {
    encoded: &'a [u8],
    identifier_list: Option<UnverifiedIdentifierListReference<'a>>,
    status_list: Option<UnverifiedStatusListReference<'a>>,
}

impl<'a> UnverifiedMsoStatus<'a> {
    /// Validate one complete draft map and known reference wire fields.
    ///
    /// The shared codec bounds bytes, depth, entries, work and duplicate keys.
    /// URI text and certificate contents remain unverified; no I/O is performed.
    /// # Errors
    /// Returns fixed input/encoding, required-field or field-type reasons.
    pub fn parse<const MAX_BYTES: usize>(encoded: &'a [u8]) -> Result<Self, ReaderError> {
        let item = validate_model(
            encoded,
            IsoEncodingProfile::Edition2Draft,
            MAX_BYTES.min(MAX_MSO_ENCODED_BYTES),
        )?;
        Self::from_item(item)
    }

    pub(crate) fn from_item(item: Item<'a>) -> Result<Self, ReaderError> {
        if item.frame().header().major_type() != MajorType::Map {
            return Err(MsoErrorReason::ExpectedMap(MsoField::Status).into());
        }
        let mut fields = item.children().map_err(map_codec_error)?;
        let (mut identifier_list, mut status_list) = (None, None);
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| MsoErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match name {
                "identifier_list" => {
                    identifier_list = Some(UnverifiedIdentifierListReference::from_item(value)?)
                }
                "status_list" => {
                    status_list = Some(UnverifiedStatusListReference::from_item(value)?)
                }
                _ => {}
            }
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            identifier_list,
            status_list,
        })
    }

    /// Borrow the exact original status map, including ignored future text fields.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// Borrow the known identifier-list reference without trusting its contents.
    #[must_use]
    pub const fn identifier_list(&self) -> Option<&UnverifiedIdentifierListReference<'a>> {
        self.identifier_list.as_ref()
    }

    /// Borrow the known indexed status-list reference without asserting its status.
    #[must_use]
    pub const fn status_list(&self) -> Option<&UnverifiedStatusListReference<'a>> {
        self.status_list.as_ref()
    }
}

impl ZeroizeOnDrop for UnverifiedMsoStatus<'_> {}
impl core::fmt::Debug for UnverifiedMsoStatus<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedMsoStatus(REDACTED)")
    }
}
