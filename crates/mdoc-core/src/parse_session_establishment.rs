// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    ErrorReason, IsoEncodingProfile, ReaderError, SessionSetupErrorReason,
    UnverifiedReaderKeyBytes, WireErrorReason,
};
use codec_cbor::general::MajorType;

/// Local establishment byte cap, not an ISO limit.
pub const MAX_SESSION_ESTABLISHMENT_ENCODED_BYTES: usize = 1_048_576;

/// Exact SessionEstablishment with unverified reader key and ciphertext.
/// 2021 9.1.1.4 / DIS 12.2.4 require both fields. Empty ciphertext
/// remains distinct from absence and is not a valid AEAD result by parsing.
/// RFU fields in the draft do not become SessionData control/status commands.
///
/// The view cannot escape protected input:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, ReaderError, SensitiveBytes, UnverifiedSessionEstablishment,
/// };
/// fn invalid_setup() -> Result<UnverifiedSessionEstablishment<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedSessionEstablishment::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct UnverifiedSessionEstablishment<'a> {
    encoded: &'a [u8],
    key: UnverifiedReaderKeyBytes<'a>,
    data: &'a [u8],
    profile: IsoEncodingProfile,
}
impl<'a> UnverifiedSessionEstablishment<'a> {
    /// Validate exact known fields and their received encoding profiles.
    ///
    /// # Errors
    /// Returns fixed field, nested-key, encoding or resource failures.
    pub fn parse<const MAX_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_BYTES.min(MAX_SESSION_ESTABLISHMENT_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let model = validate_model(encoded, profile, ceiling)?;
        if model.frame().header().major_type() != MajorType::Map {
            return Err(SessionSetupErrorReason::ExpectedMap.into());
        }
        let mut fields = model.children().map_err(map_codec_error)?;
        let (mut key, mut data) = (None, None);
        while let Some(label) = fields.next() {
            let label = label.map_err(map_codec_error)?;
            let name = label
                .frame()
                .as_text()
                .map_err(|_| SessionSetupErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match name {
                "eReaderKey" => {
                    key = Some(UnverifiedReaderKeyBytes::parse::<MAX_BYTES>(
                        value.frame().received_bytes(),
                        profile,
                    )?)
                }
                "data" => {
                    data = Some(
                        value
                            .frame()
                            .as_bytes()
                            .map_err(|_| SessionSetupErrorReason::InvalidData)?,
                    )
                }
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => return Err(SessionSetupErrorReason::UnexpectedField.into()),
            }
        }
        Ok(Self {
            encoded,
            key: key.ok_or(SessionSetupErrorReason::MissingReaderKey)?,
            data: data.ok_or(SessionSetupErrorReason::MissingData)?,
            profile,
        })
    }
    /// Borrow the complete root, including ignored draft RFU fields.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow this establishment's unverified reader-key wrapper.
    #[must_use]
    pub const fn reader_key(&self) -> &UnverifiedReaderKeyBytes<'a> {
        &self.key
    }
    /// Borrow ciphertext; no tag integrity, request validity or freshness is asserted.
    #[must_use]
    pub const fn encrypted_request(&self) -> &'a [u8] {
        self.data
    }
    /// Return the explicitly checked encoding target.
    #[must_use]
    pub const fn encoding_profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}
impl core::fmt::Debug for UnverifiedSessionEstablishment<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedSessionEstablishment(REDACTED)")
    }
}
