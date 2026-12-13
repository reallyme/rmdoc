// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    DeviceAuthenticationErrorReason, ErrorReason, ExpectedRemoteTranscript, IsoEncodingProfile,
    ReaderError, ResponseDocument, UnverifiedProximityTranscript, WireErrorReason,
};
use codec_cbor::general::{
    CborError, EncodedCbor, ErrorReason as CodecReason, FloatPolicy, LengthPolicy, Limits,
    MapOrdering, Profile, Serialization, ValueRef, encode, frame_exact,
};
use zeroize::ZeroizeOnDrop;

/// Local complete DeviceAuthenticationBytes work/output cap, not an ISO limit.
pub const MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES: usize = 1_048_576;
const ENCODED_CBOR_TAG: u64 = 24;
const DEVICE_AUTHENTICATION_CONTEXT: &str = "DeviceAuthentication";

/// Protected expected authentication payload retaining its actual source objects.
/// This is preparation for detached signature/MAC verification, not authentication,
/// device-key authorization, session freshness, issuer trust or holder liveness.
/// The caller must select the transcript from the intended local session.
///
/// It cannot outlive the actual transcript view:
/// ```compile_fail
/// use mdoc_core::{
///     EncodedDeviceAuthentication, IsoEncodingProfile, ProximityHandoverMethod, ReaderError,
///     ResponseDocument, UnverifiedProximityTranscript, encode_proximity_device_authentication,
/// };
/// fn invalid_transcript<'a>(
///     document: &'a ResponseDocument<'a>,
///     raw: &'a [u8],
/// ) -> Result<EncodedDeviceAuthentication<'a>, ReaderError> {
///     let transcript = UnverifiedProximityTranscript::parse::<4096>(
///         raw,
///         ProximityHandoverMethod::Qr,
///         IsoEncodingProfile::Iso2021,
///     )?;
///     encode_proximity_device_authentication::<4096>(document, &transcript)
/// }
/// ```
///
/// It cannot outlive the actual response document view either:
/// ```compile_fail
/// use mdoc_core::{
///     EncodedDeviceAuthentication, ErrorReason, ReaderError, UnverifiedDeviceResponse,
///     UnverifiedProximityTranscript, encode_proximity_device_authentication,
/// };
/// fn invalid_document<'a>(
///     root: &'a UnverifiedDeviceResponse<'a>,
///     transcript: &'a UnverifiedProximityTranscript<'a>,
/// ) -> Result<EncodedDeviceAuthentication<'a>, ReaderError> {
///     let document = root
///         .document_at(0)?
///         .ok_or(ReaderError::from(ErrorReason::InvalidByteRange))?;
///     encode_proximity_device_authentication::<4096>(&document, transcript)
/// }
/// ```
pub struct EncodedDeviceAuthentication<'a> {
    encoded: EncodedCbor,
    document: &'a ResponseDocument<'a>,
    transcript: &'a UnverifiedProximityTranscript<'a>,
}
// The codec output is the only owned sensitive buffer and clears on every exit.
impl ZeroizeOnDrop for EncodedDeviceAuthentication<'_> {}

/// Build 2021 9.1.3.4 / DIS 12.4.4 DeviceAuthenticationBytes.
/// Preserve the exact raw transcript array and complete DeviceNameSpacesBytes.
/// Their received tag headers are part of these inputs; never decode/re-encode
/// them or substitute SessionTranscriptBytes for the raw transcript component.
/// New array/text/tag/bstr framing is preferred and document type uses the exact
/// received UTF-8 text. Generic CBOR mechanics remain in the published codec.
///
/// # Errors
/// Returns fixed target mismatch, resource/output or shared-codec contract reasons.
pub fn encode_proximity_device_authentication<'a, const MAX_BYTES: usize>(
    document: &'a ResponseDocument<'a>,
    transcript: &'a UnverifiedProximityTranscript<'a>,
) -> Result<EncodedDeviceAuthentication<'a>, ReaderError> {
    if document.encrypted_group().is_some() {
        return Err(DeviceAuthenticationErrorReason::ContextMismatch.into());
    }
    let profile = document.response().encoding_profile();
    if profile != transcript.encoding_profile() {
        return Err(DeviceAuthenticationErrorReason::ProfileMismatch.into());
    }
    Ok(EncodedDeviceAuthentication {
        encoded: encode_for_transcript::<MAX_BYTES>(document, transcript.as_encoded())?,
        document,
        transcript,
    })
}

/// Build exact DeviceAuthenticationBytes for a host-bound remote transcript.
/// The host-selected raw array enters the same ISO payload as in proximity.
/// # Errors
/// Returns a fixed profile, context, model or resource failure.
pub fn encode_remote_device_authentication<const MAX_BYTES: usize>(
    document: &ResponseDocument<'_>,
    transcript: &ExpectedRemoteTranscript<'_>,
) -> Result<EncodedCbor, ReaderError> {
    if document.encrypted_group().is_some() {
        return Err(DeviceAuthenticationErrorReason::ContextMismatch.into());
    }
    if document.response().encoding_profile() != transcript.encoding_profile() {
        return Err(DeviceAuthenticationErrorReason::ProfileMismatch.into());
    }
    encode_for_transcript::<MAX_BYTES>(document, transcript.as_encoded())
}

pub(crate) fn encode_for_transcript<const MAX_BYTES: usize>(
    document: &ResponseDocument<'_>,
    transcript: &[u8],
) -> Result<EncodedCbor, ReaderError> {
    let profile = document.response().encoding_profile();
    let ceiling = MAX_BYTES.min(MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES);
    if ceiling == 0 {
        return Err(DeviceAuthenticationErrorReason::OutputTooLarge.into());
    }
    let limits = Limits::default()
        .with_output_bytes(ceiling)
        .map_err(encode_error)?;
    let transcript_frame =
        frame_exact(transcript, limits, LengthPolicy::DefiniteOnly).map_err(map_codec_error)?;
    let namespaces = frame_exact(
        document.device_signed().namespaces().as_encoded(),
        limits,
        LengthPolicy::DefiniteOnly,
    )
    .map_err(map_codec_error)?;
    let fields = [
        ValueRef::Text(DEVICE_AUTHENTICATION_CONTEXT),
        ValueRef::Received(&transcript_frame),
        ValueRef::Text(document.document_type().as_str()),
        ValueRef::Received(&namespaces),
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
    let payload = ValueRef::Bytes(raw.as_bytes());
    encode(
        &ValueRef::Tag(ENCODED_CBOR_TAG, &payload),
        Profile::preferred(),
        limits,
    )
    .map_err(encode_error)
}
impl<'a> EncodedDeviceAuthentication<'a> {
    /// Borrow complete tag 24 DeviceAuthenticationBytes for detached authentication.
    #[must_use]
    pub fn as_encoded(&self) -> &[u8] {
        self.encoded.as_bytes()
    }
    /// Borrow the actual response document used for type and namespace selection.
    #[must_use]
    pub const fn document(&self) -> &'a ResponseDocument<'a> {
        self.document
    }
    /// Borrow the actual caller-selected raw proximity transcript object.
    #[must_use]
    pub const fn transcript(&self) -> &'a UnverifiedProximityTranscript<'a> {
        self.transcript
    }
}
fn encode_error(error: CborError) -> ReaderError {
    match error.reason() {
        CodecReason::OutputLimit => DeviceAuthenticationErrorReason::OutputTooLarge.into(),
        CodecReason::AllocationFailure => ErrorReason::AllocationFailed.into(),
        CodecReason::ArithmeticOverflow => ErrorReason::LengthOverflow.into(),
        _ => WireErrorReason::ProviderContract.into(),
    }
}
impl core::fmt::Debug for EncodedDeviceAuthentication<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncodedDeviceAuthentication(REDACTED)")
    }
}
