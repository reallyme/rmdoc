// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::validate_model;
use crate::{ErrorReason, IsoEncodingProfile, ReaderError, SessionSetupErrorReason, Tag24Bytes};
use codec_cbor::general::MajorType;

/// Local complete reader-key wrapper cap, not an ISO limit.
pub const MAX_READER_KEY_ENCODED_BYTES: usize = 16_384;

/// Exact EReaderKeyBytes wrapper and unverified embedded map.
/// 2021 9.1.1.4 / DIS 12.2.4 define the wrapper. This does not parse
/// COSE parameters or establish a public, valid, fresh or allowed agreement key.
/// Before use, the ISO caller must select shared COSE agreement/public-material/
/// allowed-curve/full-coordinate policy. Reader roles stay outside shared COSE.
///
/// Input protection cannot end while the view remains:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, ReaderError, SensitiveBytes, UnverifiedReaderKeyBytes};
/// fn invalid_key() -> Result<UnverifiedReaderKeyBytes<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedReaderKeyBytes::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct UnverifiedReaderKeyBytes<'a> {
    wrapper: Tag24Bytes<'a>,
    profile: IsoEncodingProfile,
}
impl<'a> UnverifiedReaderKeyBytes<'a> {
    /// Validate the exact ISO wrapper and embedded map envelope only.
    ///
    /// # Errors
    /// Returns fixed wrapper, encoding, map or resource failures.
    pub fn parse<const MAX_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_BYTES.min(MAX_READER_KEY_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let wrapper = Tag24Bytes::parse::<MAX_BYTES>(encoded)?;
        validate_model(encoded, profile, ceiling)?;
        let key = validate_model(wrapper.as_payload(), profile, ceiling)?;
        if key.frame().header().major_type() != MajorType::Map {
            return Err(SessionSetupErrorReason::ExpectedReaderKeyMap.into());
        }
        Ok(Self { wrapper, profile })
    }
    /// Borrow the complete original tag and byte string, including headers.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.wrapper.as_encoded()
    }
    /// Borrow the exact unverified map for shared COSE policy validation.
    #[must_use]
    pub const fn unverified_key_cbor(&self) -> &'a [u8] {
        self.wrapper.as_payload()
    }
    /// Return the explicitly checked received encoding target.
    #[must_use]
    pub const fn encoding_profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}
impl core::fmt::Debug for UnverifiedReaderKeyBytes<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedReaderKeyBytes(REDACTED)")
    }
}
