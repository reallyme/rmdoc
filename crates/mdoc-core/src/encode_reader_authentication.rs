// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::encode_device_request::reserved;
use crate::encode_request_components::items_request;
use crate::validate_iso_cbor::map_codec_error;
use crate::{
    DocumentRequestId, EncodedDeviceRequest, ErrorReason, IsoEncodingProfile,
    ReaderAuthenticationErrorReason as Reason, ReaderError, RequestPlanProfile,
    UnverifiedProximityTranscript, WireErrorReason,
};
use codec_cbor::general::{
    CborError, EncodedCbor, ErrorReason as CodecReason, FloatPolicy, LengthPolicy, Limits,
    MapOrdering, Profile, Serialization, ValueRef, encode, frame_exact,
};
use zeroize::ZeroizeOnDrop;

/// Local complete reader-authentication output cap, not an ISO limit.
pub const MAX_READER_AUTHENTICATION_ENCODED_BYTES: usize = 1_048_576;
const ENCODED_CBOR_TAG: u64 = 24;

/// Explicit signature coverage; repeated document types remain distinct indices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderAuthenticationTarget {
    /// One DocRequest's complete ItemsRequestBytes under either profile.
    Document(DocumentRequestId),
    /// All ordered ItemsRequestBytes and request information under the draft.
    AllDocuments,
}

/// Protected detached signing payload retaining the actual request and transcript.
/// This is not a signature, credential/trust decision or authenticated delivery.
/// ReaderAuthAll envelope assembly must use version 1.1 even when the unsigned
/// base request has version 1.0. Capability preferences remain delivery policy.
///
/// It cannot outlive the actual request encoding object:
/// ```compile_fail
/// use mdoc_core::{
///     DeviceRequestPlan, EncodedReaderAuthentication, ReaderAuthenticationTarget, ReaderError,
///     UnverifiedProximityTranscript, encode_device_request,
///     encode_proximity_reader_authentication,
/// };
/// fn invalid<'a>(
///     plan: &'a DeviceRequestPlan<'a>,
///     transcript: &'a UnverifiedProximityTranscript<'a>,
/// ) -> Result<EncodedReaderAuthentication<'a>, ReaderError> {
///     let request = encode_device_request::<4096>(plan)?;
///     encode_proximity_reader_authentication::<4096>(
///         &request,
///         transcript,
///         ReaderAuthenticationTarget::AllDocuments,
///     )
/// }
/// ```
/// The actual transcript object is retained too:
/// ```compile_fail
/// use mdoc_core::{
///     EncodedDeviceRequest, EncodedReaderAuthentication, IsoEncodingProfile,
///     ProximityHandoverMethod, ReaderAuthenticationTarget, ReaderError,
///     UnverifiedProximityTranscript, encode_proximity_reader_authentication,
/// };
/// fn invalid<'a>(
///     request: &'a EncodedDeviceRequest<'a>,
///     raw: &'a [u8],
/// ) -> Result<EncodedReaderAuthentication<'a>, ReaderError> {
///     let transcript = UnverifiedProximityTranscript::parse::<4096>(
///         raw,
///         ProximityHandoverMethod::Qr,
///         IsoEncodingProfile::Edition2Draft,
///     )?;
///     encode_proximity_reader_authentication::<4096>(
///         request,
///         &transcript,
///         ReaderAuthenticationTarget::AllDocuments,
///     )
/// }
/// ```
pub struct EncodedReaderAuthentication<'a> {
    encoded: EncodedCbor,
    request: &'a EncodedDeviceRequest<'a>,
    transcript: &'a UnverifiedProximityTranscript<'a>,
    target: ReaderAuthenticationTarget,
}
// EncodedCbor clears all owned output; references retain protected source owners.
impl ZeroizeOnDrop for EncodedReaderAuthentication<'_> {}

/// Construct exact per-document or draft whole-request reader signing content.
/// 2021 9.1.4.4 / DIS 12.5.4 bind raw SessionTranscript and the same
/// complete ItemsRequestBytes used in the request. The draft whole-request form
/// also binds every request in array order and exact request information or null.
/// Received transcript tags are preserved, including wider valid 2021 headers.
/// New framing and all generic CBOR work use the shared codec.
///
/// # Errors
/// Returns fixed profile/index/version, resource, allocation or codec-contract reasons.
pub fn encode_proximity_reader_authentication<'a, const MAX_BYTES: usize>(
    request: &'a EncodedDeviceRequest<'a>,
    transcript: &'a UnverifiedProximityTranscript<'a>,
    target: ReaderAuthenticationTarget,
) -> Result<EncodedReaderAuthentication<'a>, ReaderError> {
    let profile = transcript.encoding_profile();
    let expected = match request.plan().profile() {
        RequestPlanProfile::Iso2021 => IsoEncodingProfile::Iso2021,
        RequestPlanProfile::Edition2Draft => IsoEncodingProfile::Edition2Draft,
    };
    if expected != profile {
        return Err(Reason::ProfileMismatch.into());
    }
    if target == ReaderAuthenticationTarget::AllDocuments && profile == IsoEncodingProfile::Iso2021
    {
        return Err(Reason::DraftFeatureNotAllowed.into());
    }
    request
        .plan()
        .ensure_engagement_major_ceiling(transcript.engagement().version())?;
    let ceiling = MAX_BYTES.min(MAX_READER_AUTHENTICATION_ENCODED_BYTES);
    if ceiling == 0 {
        return Err(Reason::OutputTooLarge.into());
    }
    let limits = Limits::default()
        .with_output_bytes(ceiling)
        .map_err(encoding_error)?;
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
    let transcript_frame = frame_exact(transcript.as_encoded(), limits, LengthPolicy::DefiniteOnly)
        .map_err(map_codec_error)?;
    let raw = match target {
        ReaderAuthenticationTarget::Document(id) => {
            let items = frame_exact(
                request.items_request_bytes(id)?,
                limits,
                LengthPolicy::DefiniteOnly,
            )
            .map_err(map_codec_error)?;
            encode(
                &ValueRef::Array(&[
                    ValueRef::Text("ReaderAuthentication"),
                    ValueRef::Received(&transcript_frame),
                    ValueRef::Received(&items),
                ]),
                preservation,
                limits,
            )
            .map_err(encoding_error)?
        }
        ReaderAuthenticationTarget::AllDocuments => {
            let (documents, info) = request.components()?;
            let mut items = reserved(request.plan().documents().len())?;
            for document in documents.children().map_err(map_codec_error)? {
                items.push(items_request(&document.map_err(map_codec_error)?)?);
            }
            let mut frames = reserved(items.len())?;
            for item in &items {
                frames.push(item.frame());
            }
            let mut values = reserved(frames.len())?;
            for frame in &frames {
                values.push(ValueRef::Received(frame));
            }
            let info_frame = info.as_ref().map(|item| item.frame());
            let info = match info_frame.as_ref() {
                Some(frame) => ValueRef::Received(frame),
                None => ValueRef::Null,
            };
            encode(
                &ValueRef::Array(&[
                    ValueRef::Text("ReaderAuthenticationAll"),
                    ValueRef::Received(&transcript_frame),
                    ValueRef::Array(&values),
                    info,
                ]),
                preservation,
                limits,
            )
            .map_err(encoding_error)?
        }
    };
    let payload = ValueRef::Bytes(raw.as_bytes());
    let encoded = encode(
        &ValueRef::Tag(ENCODED_CBOR_TAG, &payload),
        Profile::preferred(),
        limits,
    )
    .map_err(encoding_error)?;
    Ok(EncodedReaderAuthentication {
        encoded,
        request,
        transcript,
        target,
    })
}

impl<'a> EncodedReaderAuthentication<'a> {
    /// Borrow complete tag 24 signing content. COSE external AAD must be empty.
    /// ```compile_fail
    /// use mdoc_core::EncodedReaderAuthentication;
    /// fn invalid<'a>(owner: EncodedReaderAuthentication<'a>) -> &'a [u8] {
    ///     owner.as_encoded()
    /// }
    /// ```
    #[must_use]
    pub fn as_encoded(&self) -> &[u8] {
        self.encoded.as_bytes()
    }
    /// Borrow the actual protected request used to select authenticated fields.
    #[must_use]
    pub const fn request(&self) -> &'a EncodedDeviceRequest<'a> {
        self.request
    }
    /// Borrow the actual caller-selected raw proximity transcript.
    #[must_use]
    pub const fn transcript(&self) -> &'a UnverifiedProximityTranscript<'a> {
        self.transcript
    }
    /// Return the explicit exact signature coverage.
    #[must_use]
    pub const fn target(&self) -> ReaderAuthenticationTarget {
        self.target
    }
    /// Wire version required to assemble the authenticated request.
    #[must_use]
    pub const fn required_request_version(&self) -> &'static str {
        match self.target {
            ReaderAuthenticationTarget::Document(_) => self.request.wire_version(),
            ReaderAuthenticationTarget::AllDocuments => "1.1",
        }
    }
}
impl core::fmt::Debug for EncodedReaderAuthentication<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncodedReaderAuthentication(REDACTED)")
    }
}
fn encoding_error(error: CborError) -> ReaderError {
    match error.reason() {
        CodecReason::OutputLimit => Reason::OutputTooLarge.into(),
        CodecReason::AllocationFailure => ErrorReason::AllocationFailed.into(),
        CodecReason::ArithmeticOverflow => ErrorReason::LengthOverflow.into(),
        CodecReason::DepthLimit
        | CodecReason::NodeLimit
        | CodecReason::EntryLimit
        | CodecReason::ByteStringLimit
        | CodecReason::TextLimit
        | CodecReason::WorkLimit => WireErrorReason::ResourceLimit.into(),
        _ => WireErrorReason::ProviderContract.into(),
    }
}
