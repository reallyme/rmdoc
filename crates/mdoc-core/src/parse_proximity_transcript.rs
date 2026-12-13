// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::match_engagement_context::check_acquisition;
use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    ErrorReason, IsoEncodingProfile, ProximityHandover, ProximityHandoverMethod, ReaderError,
    SessionSetupErrorReason, Tag24Bytes, UnverifiedDeviceEngagement, UnverifiedReaderKeyBytes,
    WireErrorReason,
};
use codec_cbor::general::MajorType;

/// Local raw/wrapped transcript cap, not an ISO limit.
pub const MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES: usize = 524_288;
const TRANSCRIPT_ENTRIES: u64 = 3;
const NULL_SIMPLE_VALUE: u8 = 22;

/// Exact raw proximity SessionTranscript array, without the outer tag-24 wrapper.
/// 2021 9.1.5.1 / DIS 12.7.1 define the three associated inputs.
/// Null/external-flow alternatives are not implemented by this proximity model.
/// A tagged map in the second slot remains an unverified key envelope; shape
/// cannot distinguish it from other map-shaped payloads such as encryption
/// parameters. Shared key validation and actual local transcript matching are
/// required before cryptographic use. No peer/session is authenticated here.
///
/// The raw view cannot escape input ownership:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, ProximityHandoverMethod, ReaderError, SensitiveBytes,
///     UnverifiedProximityTranscript,
/// };
/// fn invalid_raw() -> Result<UnverifiedProximityTranscript<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedProximityTranscript::parse::<1024>(
///         owner.as_slice(),
///         ProximityHandoverMethod::Qr,
///         IsoEncodingProfile::Iso2021,
///     )
/// }
/// ```
pub struct UnverifiedProximityTranscript<'a> {
    encoded: &'a [u8],
    engagement_bytes: Tag24Bytes<'a>,
    engagement: UnverifiedDeviceEngagement<'a>,
    reader_key: UnverifiedReaderKeyBytes<'a>,
    handover: ProximityHandover<'a>,
    profile: IsoEncodingProfile,
}
impl<'a> UnverifiedProximityTranscript<'a> {
    /// Validate one raw array against the caller's independently selected method.
    ///
    /// # Errors
    /// Returns fixed arity, unsupported/null, component/profile or resource reasons.
    pub fn parse<const MAX_BYTES: usize>(
        encoded: &'a [u8],
        method: ProximityHandoverMethod,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_BYTES.min(MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let model = validate_model(encoded, profile, ceiling)?;
        if model.frame().header().major_type() != MajorType::Array {
            return Err(SessionSetupErrorReason::ExpectedTranscriptArray.into());
        }
        if model.frame().header().argument() != Some(TRANSCRIPT_ENTRIES) {
            return Err(SessionSetupErrorReason::TranscriptArity.into());
        }
        let mut fields = model.children().map_err(map_codec_error)?;
        let engagement = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        if engagement
            .frame()
            .header()
            .simple_value()
            .map_err(map_codec_error)?
            == Some(NULL_SIMPLE_VALUE)
        {
            return Err(SessionSetupErrorReason::UnsupportedNullEngagement.into());
        }
        let engagement_bytes = Tag24Bytes::parse::<MAX_BYTES>(engagement.frame().received_bytes())?;
        let engagement =
            UnverifiedDeviceEngagement::parse::<MAX_BYTES>(engagement_bytes.as_payload(), profile)?;
        check_acquisition(&engagement, method)?;
        let reader_key = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        if reader_key
            .frame()
            .header()
            .simple_value()
            .map_err(map_codec_error)?
            == Some(NULL_SIMPLE_VALUE)
        {
            return Err(SessionSetupErrorReason::UnsupportedNullReaderKey.into());
        }
        let reader_key = UnverifiedReaderKeyBytes::parse::<MAX_BYTES>(
            reader_key.frame().received_bytes(),
            profile,
        )?;
        let handover = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let handover = ProximityHandover::parse::<MAX_BYTES>(
            handover.frame().received_bytes(),
            method,
            profile,
        )?;
        Ok(Self {
            encoded,
            engagement_bytes,
            engagement,
            reader_key,
            handover,
            profile,
        })
    }
    /// Borrow raw SessionTranscript array bytes, not SessionTranscriptBytes.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the complete first-slot tag-24 wrapper, including its headers.
    #[must_use]
    pub const fn device_engagement_bytes(&self) -> &Tag24Bytes<'a> {
        &self.engagement_bytes
    }
    /// Borrow the embedded unverified engagement associated with this array.
    #[must_use]
    pub const fn engagement(&self) -> &UnverifiedDeviceEngagement<'a> {
        &self.engagement
    }
    /// Borrow the second-slot unverified reader key.
    #[must_use]
    pub const fn reader_key(&self) -> &UnverifiedReaderKeyBytes<'a> {
        &self.reader_key
    }
    /// Borrow the selected proximity handover component.
    #[must_use]
    pub const fn handover(&self) -> &ProximityHandover<'a> {
        &self.handover
    }
    /// Return the explicit received encoding target.
    #[must_use]
    pub const fn encoding_profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}
/// Exact SessionTranscriptBytes, distinct from its raw embedded array.
///
/// The wrapper cannot escape input ownership:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, ProximityHandoverMethod, ReaderError, SensitiveBytes,
///     UnverifiedProximityTranscriptBytes,
/// };
/// fn invalid_wrapped() -> Result<UnverifiedProximityTranscriptBytes<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedProximityTranscriptBytes::parse::<1024>(
///         owner.as_slice(),
///         ProximityHandoverMethod::Qr,
///         IsoEncodingProfile::Iso2021,
///     )
/// }
/// ```
pub struct UnverifiedProximityTranscriptBytes<'a> {
    wrapper: Tag24Bytes<'a>,
    transcript: UnverifiedProximityTranscript<'a>,
}
impl<'a> UnverifiedProximityTranscriptBytes<'a> {
    /// Validate the complete outer wrapper and its embedded proximity array.
    ///
    /// # Errors
    /// Returns fixed wrapper/encoding/component and resource failures.
    pub fn parse<const MAX_BYTES: usize>(
        encoded: &'a [u8],
        method: ProximityHandoverMethod,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_BYTES.min(MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let wrapper = Tag24Bytes::parse::<MAX_BYTES>(encoded)?;
        validate_model(encoded, profile, ceiling)?;
        let transcript = UnverifiedProximityTranscript::parse::<MAX_BYTES>(
            wrapper.as_payload(),
            method,
            profile,
        )?;
        Ok(Self {
            wrapper,
            transcript,
        })
    }
    /// Borrow full SessionTranscriptBytes, including the outer tag/bstr headers.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.wrapper.as_encoded()
    }
    /// Borrow the exact associated raw SessionTranscript view.
    #[must_use]
    pub const fn transcript(&self) -> &UnverifiedProximityTranscript<'a> {
        &self.transcript
    }
}
impl core::fmt::Debug for UnverifiedProximityTranscript<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedProximityTranscript(REDACTED)")
    }
}
impl core::fmt::Debug for UnverifiedProximityTranscriptBytes<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedProximityTranscriptBytes(REDACTED)")
    }
}
