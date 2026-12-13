// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    EngagementErrorReason, EngagementField, ErrorReason, IsoEncodingProfile, ReaderError,
    Tag24Bytes, WireErrorReason,
};
use codec_cbor::general::{Item, MajorType};

/// Local encoded Security cap, not an ISO limit.
pub const MAX_ENGAGEMENT_SECURITY_ENCODED_BYTES: usize = 16_384;

/// Public suite metadata; recognition supplies no validated key or crypto capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngagementCipherSuiteHint {
    /// Suite code one from 2021 9.1.5.2 / DIS 12.7.2.
    Suite1,
    /// An unknown positive, zero or negative suite identifier, retained exactly.
    Unrecognized,
}
/// Exact Security tuple and embedded key-map envelope, explicitly unverified.
///
/// 2021 8.2.1.1/9.1.1.4 / DIS 9.1/12.2.4 associate the suite and
/// EDeviceKeyBytes. A map may still be an invalid/private/unsupported COSE key.
/// Shared COSE must validate the original map with caller-selected agreement,
/// curve, public-material and device compression policies before any use.
/// The borrowed component cannot escape its actual parent:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, ReaderError, UnverifiedDeviceEngagement, UnverifiedEngagementSecurity,
/// };
/// fn invalid_security<'a>(
///     input: &'a [u8],
/// ) -> Result<&'a UnverifiedEngagementSecurity<'a>, ReaderError> {
///     let root = UnverifiedDeviceEngagement::parse::<1024>(input, IsoEncodingProfile::Iso2021)?;
///     Ok(root.security())
/// }
/// ```
pub struct UnverifiedEngagementSecurity<'a> {
    encoded: &'a [u8],
    suite_cbor: &'a [u8],
    suite_hint: EngagementCipherSuiteHint,
    key: Tag24Bytes<'a>,
}
impl<'a> UnverifiedEngagementSecurity<'a> {
    pub(crate) fn from_item(
        item: Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let encoded = item.frame().received_bytes();
        if encoded.len() > MAX_ENGAGEMENT_SECURITY_ENCODED_BYTES {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let header = item.frame().header();
        if header.major_type() != MajorType::Array {
            return Err(EngagementErrorReason::ExpectedArray(EngagementField::Security).into());
        }
        if header.argument() != Some(2) {
            return Err(EngagementErrorReason::SecurityArity.into());
        }
        let mut fields = item.children().map_err(map_codec_error)?;
        let suite = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let header = suite.frame().header();
        if !matches!(
            header.major_type(),
            MajorType::Unsigned | MajorType::Negative
        ) {
            return Err(EngagementErrorReason::ExpectedIntegerSuite.into());
        }
        let suite_hint =
            if header.major_type() == MajorType::Unsigned && header.argument() == Some(1) {
                EngagementCipherSuiteHint::Suite1
            } else {
                EngagementCipherSuiteHint::Unrecognized
            };
        let raw = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let key = Tag24Bytes::parse::<MAX_ENGAGEMENT_SECURITY_ENCODED_BYTES>(
            raw.frame().received_bytes(),
        )?;
        if profile == IsoEncodingProfile::Edition2Draft {
            key.require_preferred_headers()?;
        }
        let key_map = validate_model(
            key.as_payload(),
            profile,
            MAX_ENGAGEMENT_SECURITY_ENCODED_BYTES,
        )?;
        if key_map.frame().header().major_type() != MajorType::Map {
            return Err(EngagementErrorReason::ExpectedMap(EngagementField::DeviceKey).into());
        }
        Ok(Self {
            encoded,
            suite_cbor: suite.frame().received_bytes(),
            suite_hint,
            key,
        })
    }
    /// Borrow the original two-entry tuple.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the complete signed CBOR integer without narrowing or rewriting.
    #[must_use]
    pub const fn cipher_suite_cbor(&self) -> &'a [u8] {
        self.suite_cbor
    }
    /// Return recognition metadata, never evidence of an implemented/usable suite.
    #[must_use]
    pub const fn cipher_suite_hint(&self) -> EngagementCipherSuiteHint {
        self.suite_hint
    }
    /// Borrow the complete original EDeviceKeyBytes wrapper.
    #[must_use]
    pub const fn e_device_key_bytes(&self) -> &Tag24Bytes<'a> {
        &self.key
    }
    /// Borrow the exact unverified embedded map for shared COSE policy validation.
    #[must_use]
    pub const fn unverified_device_key_cbor(&self) -> &'a [u8] {
        self.key.as_payload()
    }
}
impl core::fmt::Debug for UnverifiedEngagementSecurity<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedEngagementSecurity(REDACTED)")
    }
}
