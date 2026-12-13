// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    ErrorReason, IsoEncodingProfile, MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES,
    ProximityEngagementContext, ReaderError, SessionSetupErrorReason,
    UnverifiedProximityTranscriptBytes, UnverifiedReaderKeyBytes, WireErrorReason,
};
use codec_cbor::general::{
    CborError, EncodedCbor, ErrorReason as CodecReason, FloatPolicy, LengthPolicy, Limits,
    MapOrdering, Profile, Serialization, ValueRef, encode, frame_exact,
};
use zeroize::ZeroizeOnDrop;

const ENCODED_CBOR_TAG: u64 = 24;

/// Protected local transcript encoding retaining its actual acquisition and key inputs.
/// The owned codec buffer zeroizes; references cannot replace those input objects.
/// Key validity/freshness, suite support and session cryptography remain unverified.
///
/// Encoding cannot escape its actual context:
/// ```compile_fail
/// use mdoc_core::{
///     EncodedProximityTranscript, HandoverCapture, ProximityHandover, ReaderError,
///     UnverifiedDeviceEngagement, UnverifiedReaderKeyBytes, encode_proximity_transcript,
///     match_proximity_engagement,
/// };
/// fn invalid_encoding<'a>(
///     root: &'a UnverifiedDeviceEngagement<'a>,
///     capture: &'a HandoverCapture<'a>,
///     handover: &'a ProximityHandover<'a>,
///     key: &'a UnverifiedReaderKeyBytes<'a>,
/// ) -> Result<EncodedProximityTranscript<'a>, ReaderError> {
///     let context = match_proximity_engagement(root, capture, handover)?;
///     encode_proximity_transcript::<1024>(&context, key)
/// }
/// ```
pub struct EncodedProximityTranscript<'a> {
    encoded: EncodedCbor,
    context: &'a ProximityEngagementContext<'a>,
    reader_key: &'a UnverifiedReaderKeyBytes<'a>,
}
// EncodedCbor is the only owned byte buffer and wipes on destruction.
impl ZeroizeOnDrop for EncodedProximityTranscript<'_> {}

/// Encode the proximity array and outer tag-24 wrapper through the shared codec.
/// 2021 9.1.5.1 / DIS 12.7.1 require exact engagement, reader-key and
/// handover inputs. New framing is preferred; original component bytes are not
/// normalized. 2021 permits wide tag headers in the preserved reader-key wrapper.
/// This operation creates no key, performs no encryption and starts no session.
///
/// # Errors
/// Returns fixed profile/output/resource or shared-provider contract failures.
pub fn encode_proximity_transcript<'a, const MAX_BYTES: usize>(
    context: &'a ProximityEngagementContext<'a>,
    reader_key: &'a UnverifiedReaderKeyBytes<'a>,
) -> Result<EncodedProximityTranscript<'a>, ReaderError> {
    let profile = context.engagement().encoding_profile();
    if reader_key.encoding_profile() != profile {
        return Err(SessionSetupErrorReason::ProfileMismatch.into());
    }
    let ceiling = MAX_BYTES.min(MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES);
    if ceiling == 0 {
        return Err(SessionSetupErrorReason::OutputTooLarge.into());
    }
    let limits = Limits::default()
        .with_output_bytes(ceiling)
        .map_err(encode_error)?;
    let key = frame_exact(reader_key.as_encoded(), limits, LengthPolicy::DefiniteOnly)
        .map_err(map_codec_error)?;
    let handover = frame_exact(
        context.handover().as_encoded(),
        limits,
        LengthPolicy::DefiniteOnly,
    )
    .map_err(map_codec_error)?;
    let engagement = ValueRef::Bytes(context.engagement().as_encoded());
    let fields = [
        ValueRef::Tag(ENCODED_CBOR_TAG, &engagement),
        ValueRef::Received(&key),
        ValueRef::Received(&handover),
    ];
    let preservation = match profile {
        IsoEncodingProfile::Iso2021 => Profile::new(
            Serialization::Received,
            LengthPolicy::DefiniteOnly,
            FloatPolicy::All,
            MapOrdering::Received,
        )
        .map_err(map_codec_error)?,
        IsoEncodingProfile::Edition2Draft => Profile::preferred(),
    };
    let raw = encode(&ValueRef::Array(&fields), preservation, limits).map_err(encode_error)?;
    let raw_bytes = ValueRef::Bytes(raw.as_bytes());
    let encoded = encode(
        &ValueRef::Tag(ENCODED_CBOR_TAG, &raw_bytes),
        Profile::preferred(),
        limits,
    )
    .map_err(encode_error)?;
    {
        UnverifiedProximityTranscriptBytes::parse::<MAX_BYTES>(
            encoded.as_bytes(),
            context.capture().method(),
            profile,
        )?;
    }
    Ok(EncodedProximityTranscript {
        encoded,
        context,
        reader_key,
    })
}
impl<'a> EncodedProximityTranscript<'a> {
    /// Borrow complete locally constructed SessionTranscriptBytes for exact hashing.
    #[must_use]
    pub fn as_encoded(&self) -> &[u8] {
        self.encoded.as_bytes()
    }
    /// Borrow a distinct wrapped/raw wire view tied to this protected owner.
    ///
    /// # Errors
    /// Returns fixed component/profile/resource reasons if parsing fails.
    pub fn view(&self) -> Result<UnverifiedProximityTranscriptBytes<'_>, ReaderError> {
        UnverifiedProximityTranscriptBytes::parse::<MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES>(
            self.as_encoded(),
            self.context.capture().method(),
            self.context.engagement().encoding_profile(),
        )
    }
    /// Borrow the actual acquisition-context object used to build this encoding.
    #[must_use]
    pub const fn context(&self) -> &'a ProximityEngagementContext<'a> {
        self.context
    }
    /// Borrow the actual original reader-key wrapper object.
    #[must_use]
    pub const fn reader_key(&self) -> &'a UnverifiedReaderKeyBytes<'a> {
        self.reader_key
    }
}
fn encode_error(error: CborError) -> ReaderError {
    match error.reason() {
        CodecReason::OutputLimit => SessionSetupErrorReason::OutputTooLarge.into(),
        CodecReason::AllocationFailure => ErrorReason::AllocationFailed.into(),
        CodecReason::ArithmeticOverflow => ErrorReason::LengthOverflow.into(),
        _ => WireErrorReason::ProviderContract.into(),
    }
}
impl core::fmt::Debug for EncodedProximityTranscript<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncodedProximityTranscript(REDACTED)")
    }
}
