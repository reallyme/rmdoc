// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{IsoEncodingProfile, MsoErrorReason, MsoField, ReaderError, WireErrorReason};
use codec_cbor::general::{Item, MajorType};

/// Local encoded validity-component cap, not an ISO limit.
pub const MAX_MSO_VALIDITY_ENCODED_BYTES: usize = 4096;

/// Exact tag-zero/text envelope, without a validated instant or date profile.
///
/// Generic tag validity, calendar ranges, UTC/fraction restrictions, leap-second
/// handling and safe comparison require a separate semantic decoder. This view
/// provides no ordering, Unix conversion or implicit validity decision. Original
/// text can be malformed RFC 3339 and must not enter temporal policy unchecked.
pub struct UnverifiedMsoTimestamp<'a> {
    encoded: &'a [u8],
    text: &'a str,
}
impl<'a> UnverifiedMsoTimestamp<'a> {
    fn from_item(item: Item<'a>, field: MsoField) -> Result<Self, ReaderError> {
        let header = item.frame().header();
        if header.major_type() != MajorType::Tag || header.argument() != Some(0) {
            return Err(MsoErrorReason::ExpectedTimestamp(field).into());
        }
        let child = item
            .children()
            .map_err(map_codec_error)?
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let text = child
            .frame()
            .as_text()
            .map_err(|_| MsoErrorReason::ExpectedTimestamp(field))?;
        Ok(Self {
            encoded: item.frame().received_bytes(),
            text,
        })
    }
    /// Borrow the complete original tag/text bytes, without semantic acceptance.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow unvalidated text; this is not a trusted date or clock value.
    #[must_use]
    pub const fn unvalidated_text(&self) -> &'a str {
        self.text
    }
}

/// Exact ValidityInfo wire fields, without calendar, ordering or validity evidence.
///
/// 2021 9.1.2.4 / DIS 12.3.4 define the required date envelopes. The
/// semantic whole-second UTC rules and signed <= validFrom < validUntil checks
/// remain unperformed here. Certificate/current-time checks require authenticated
/// dates and explicit trust/clock input. Draft RFU fields grant no temporal claim.
///
/// The wire view cannot escape its protected owner:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, ReaderError, SensitiveBytes, UnverifiedMsoValidityInfo};
/// fn invalid_validity() -> Result<UnverifiedMsoValidityInfo<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedMsoValidityInfo::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct UnverifiedMsoValidityInfo<'a> {
    encoded: &'a [u8],
    signed: UnverifiedMsoTimestamp<'a>,
    valid_from: UnverifiedMsoTimestamp<'a>,
    valid_until: UnverifiedMsoTimestamp<'a>,
    expected_update: Option<UnverifiedMsoTimestamp<'a>>,
}
impl<'a> UnverifiedMsoValidityInfo<'a> {
    /// Validate required/optional date envelopes without interpreting their text.
    ///
    /// # Errors
    /// Returns fixed CBOR, field/envelope or local resource failures.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let model = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_MSO_VALIDITY_ENCODED_BYTES),
        )?;
        if model.frame().header().major_type() != MajorType::Map {
            return Err(MsoErrorReason::ExpectedMap(MsoField::ValidityInfo).into());
        }
        let mut signed = None;
        let mut valid_from = None;
        let mut valid_until = None;
        let mut expected_update = None;
        let mut fields = model.children().map_err(map_codec_error)?;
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
                "signed" => {
                    signed = Some(UnverifiedMsoTimestamp::from_item(value, MsoField::Signed)?)
                }
                "validFrom" => {
                    valid_from = Some(UnverifiedMsoTimestamp::from_item(
                        value,
                        MsoField::ValidFrom,
                    )?)
                }
                "validUntil" => {
                    valid_until = Some(UnverifiedMsoTimestamp::from_item(
                        value,
                        MsoField::ValidUntil,
                    )?)
                }
                "expectedUpdate" => {
                    expected_update = Some(UnverifiedMsoTimestamp::from_item(
                        value,
                        MsoField::ExpectedUpdate,
                    )?)
                }
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => return Err(MsoErrorReason::UnexpectedField(MsoField::ValidityInfo).into()),
            }
        }
        Ok(Self {
            encoded,
            signed: signed.ok_or(MsoErrorReason::MissingField(MsoField::Signed))?,
            valid_from: valid_from.ok_or(MsoErrorReason::MissingField(MsoField::ValidFrom))?,
            valid_until: valid_until.ok_or(MsoErrorReason::MissingField(MsoField::ValidUntil))?,
            expected_update,
        })
    }
    /// Borrow the complete original map, including ignored draft fields.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the unverified signature date envelope.
    #[must_use]
    pub const fn signed(&self) -> &UnverifiedMsoTimestamp<'a> {
        &self.signed
    }
    /// Borrow the unverified validity-start envelope.
    #[must_use]
    pub const fn valid_from(&self) -> &UnverifiedMsoTimestamp<'a> {
        &self.valid_from
    }
    /// Borrow the unverified validity-end envelope.
    #[must_use]
    pub const fn valid_until(&self) -> &UnverifiedMsoTimestamp<'a> {
        &self.valid_until
    }
    /// Borrow the optional unverified expected-update envelope, retaining absence.
    #[must_use]
    pub const fn expected_update(&self) -> Option<&UnverifiedMsoTimestamp<'a>> {
        self.expected_update.as_ref()
    }
}
impl core::fmt::Debug for UnverifiedMsoTimestamp<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedMsoTimestamp(REDACTED)")
    }
}
impl core::fmt::Debug for UnverifiedMsoValidityInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedMsoValidityInfo(REDACTED)")
    }
}
