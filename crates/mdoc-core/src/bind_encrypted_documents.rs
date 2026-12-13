// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    DocumentEncryptionErrorReason as Reason, EncodedDeviceRequest, EncodedProximityTranscript,
    EncryptionParametersBytes, ExpectedRemoteTranscript, IsoEncodingProfile,
    MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES, ProtocolVersion, ReaderError,
    RemotePresentationProfile, RequestPlanProfile, SessionSetupErrorReason,
    UnverifiedDeviceResponse, UnverifiedEncryptedDocuments,
};
use codec_cbor::general::{
    EncodedCbor, LengthPolicy, Limits, Profile, ValueRef, encode, frame_exact, validate_exact,
};
use zeroize::ZeroizeOnDrop;

const ENCODED_CBOR_TAG: u64 = 24;

enum EncryptionSession<'a> {
    Proximity(&'a EncodedProximityTranscript<'a>),
    Remote(&'a ExpectedRemoteTranscript<'a>),
}

/// Draft HPKE inputs tied to an original request, response group and exact transcript.
/// This receipt binds wire context. It does not authenticate the sender or prove that
/// the request was delivered. Construct it with the request sent on the active session.
pub struct BoundEncryptedDocuments<'a> {
    group: UnverifiedEncryptedDocuments<'a>,
    position: usize,
    request: &'a EncodedDeviceRequest<'a>,
    response: &'a UnverifiedDeviceResponse<'a>,
    session: EncryptionSession<'a>,
    parameters: &'a EncryptionParametersBytes<'a>,
    info: EncodedCbor,
}

impl ZeroizeOnDrop for BoundEncryptedDocuments<'_> {}

impl<'a> BoundEncryptedDocuments<'a> {
    /// Bind the received DocRequestID to the exact emitted parameters and encode
    /// the unwrapped transcript array required by DIS 12.6.4 and 12.7.1.
    /// # Errors
    /// Returns fixed group, request/profile/context, or output/resource reasons.
    pub fn bind<const MAX_INFO_BYTES: usize>(
        request: &'a EncodedDeviceRequest<'a>,
        response: &'a UnverifiedDeviceResponse<'a>,
        session: &'a EncodedProximityTranscript<'a>,
        group_position: usize,
    ) -> Result<Self, ReaderError> {
        let context = session.context();
        if request.plan().profile() != RequestPlanProfile::Edition2Draft
            || response.encoding_profile() != IsoEncodingProfile::Edition2Draft
            || context.engagement().encoding_profile() != IsoEncodingProfile::Edition2Draft
        {
            return Err(Reason::DraftProfileRequired.into());
        }
        response.version().ensure_supported_major()?;
        response
            .version()
            .ensure_major_not_newer_than(context.engagement().version())?;
        response
            .version()
            .ensure_major_not_newer_than(ProtocolVersion::parse(request.wire_version())?)?;
        let group = response
            .encrypted_document_at(group_position)?
            .ok_or(Reason::UnrequestedGroup)?;
        let parameters = request
            .information()
            .and_then(|information| information.document(group.request_id()))
            .and_then(crate::DocumentRequestInfo::response_encryption)
            .ok_or(Reason::UnrequestedGroup)?;
        let limits = Limits::default()
            .with_output_bytes(MAX_INFO_BYTES.min(MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES))
            .map_err(map_codec_error)?;
        let parameters_frame =
            frame_exact(parameters.as_encoded(), limits, LengthPolicy::DefiniteOnly)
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
            ValueRef::Received(&parameters_frame),
            ValueRef::Received(&handover),
        ];
        // HPKE takes the encoded SessionTranscript array as info. Session
        // encryption hashes tagged SessionTranscriptBytes and uses its own key slot.
        let info = encode(&ValueRef::Array(&fields), Profile::preferred(), limits)
            .map_err(map_codec_error)?;
        Ok(Self {
            group,
            position: group_position,
            request,
            response,
            session: EncryptionSession::Proximity(session),
            parameters,
            info,
        })
    }

    /// Bind draft document encryption to an explicitly selected ISO out-of-band
    /// retrieval transaction. DIS 12.6.4/12.7.1 replace the reader-key slot with
    /// exact emitted EncryptionParametersBytes. TS 18013-7:2025 A.8 permits an
    /// externally defined handover when engagement is out of band. Final
    /// OpenID4VP profiles are rejected: B.2.6 requires their second slot null.
    /// # Errors
    /// Returns fixed draft, remote-profile, group/request, version or bound errors.
    pub fn bind_remote<const MAX_INFO_BYTES: usize>(
        request: &'a EncodedDeviceRequest<'a>,
        response: &'a UnverifiedDeviceResponse<'a>,
        session: &'a ExpectedRemoteTranscript<'a>,
        group_position: usize,
    ) -> Result<Self, ReaderError> {
        if request.plan().profile() != RequestPlanProfile::Edition2Draft
            || response.encoding_profile() != IsoEncodingProfile::Edition2Draft
            || session.encoding_profile() != IsoEncodingProfile::Edition2Draft
        {
            return Err(Reason::DraftProfileRequired.into());
        }
        if session.presentation_profile() != RemotePresentationProfile::IsoDeviceRetrievalOutOfBand
        {
            return Err(SessionSetupErrorReason::RemoteTranscriptShape.into());
        }
        response.version().ensure_supported_major()?;
        response
            .version()
            .ensure_major_not_newer_than(ProtocolVersion::parse(request.wire_version())?)?;
        let group = response
            .encrypted_document_at(group_position)?
            .ok_or(Reason::UnrequestedGroup)?;
        let parameters = request
            .information()
            .and_then(|information| information.document(group.request_id()))
            .and_then(crate::DocumentRequestInfo::response_encryption)
            .ok_or(Reason::UnrequestedGroup)?;
        let limits = Limits::default()
            .with_output_bytes(MAX_INFO_BYTES.min(MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES))
            .map_err(map_codec_error)?;
        let parameters_frame =
            frame_exact(parameters.as_encoded(), limits, LengthPolicy::DefiniteOnly)
                .map_err(map_codec_error)?;
        let transcript = validate_exact(session.as_encoded(), Profile::preferred(), limits)
            .map_err(map_codec_error)?;
        let handover = transcript
            .children()
            .map_err(map_codec_error)?
            .nth(2)
            .ok_or(SessionSetupErrorReason::RemoteTranscriptShape)?
            .map_err(map_codec_error)?;
        let fields = [
            ValueRef::Null,
            ValueRef::Received(&parameters_frame),
            ValueRef::Received(handover.frame()),
        ];
        let info = encode(&ValueRef::Array(&fields), Profile::preferred(), limits)
            .map_err(map_codec_error)?;
        Ok(Self {
            group,
            position: group_position,
            request,
            response,
            session: EncryptionSession::Remote(session),
            parameters,
            info,
        })
    }

    /// Borrow the exact encrypted group used for this binding.
    #[must_use]
    pub const fn group(&self) -> &UnverifiedEncryptedDocuments<'a> {
        &self.group
    }

    /// Return the received group position in the outer response.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Borrow the exact request providing the encryption parameters.
    #[must_use]
    pub const fn request(&self) -> &'a EncodedDeviceRequest<'a> {
        self.request
    }

    /// Borrow the original enclosing response without reconstructing its bytes.
    #[must_use]
    pub const fn response(&self) -> &'a UnverifiedDeviceResponse<'a> {
        self.response
    }

    /// Borrow the proximity transcript when this binding came from a proximity
    /// operation. A remote context never masquerades as a native radio session.
    #[must_use]
    pub const fn session(&self) -> Option<&'a EncodedProximityTranscript<'a>> {
        match self.session {
            EncryptionSession::Proximity(session) => Some(session),
            _ => None,
        }
    }

    /// Borrow the explicitly selected out-of-band retrieval context, if remote.
    #[must_use]
    pub const fn remote_session(&self) -> Option<&'a ExpectedRemoteTranscript<'a>> {
        match self.session {
            EncryptionSession::Remote(session) => Some(session),
            _ => None,
        }
    }

    /// Compare the identity of the retained context owner, including its mode.
    /// Equal bytes from a different transaction are not the same session.
    #[must_use]
    pub fn same_session(&self, other: &Self) -> bool {
        match (&self.session, &other.session) {
            (EncryptionSession::Proximity(left), EncryptionSession::Proximity(right)) => {
                core::ptr::eq(*left, *right)
            }
            (EncryptionSession::Remote(left), EncryptionSession::Remote(right)) => {
                core::ptr::eq(*left, *right)
            }
            _ => false,
        }
    }

    /// Borrow the exact output parameters from the referenced DocRequest.
    #[must_use]
    pub const fn parameters(&self) -> &'a EncryptionParametersBytes<'a> {
        self.parameters
    }

    /// Encode the alternate SessionTranscriptBytes for device-MAC key derivation.
    /// DIS 12.4.5 and 12.6.4 use the tagged form in the salt and
    /// the untagged alternate transcript for HPKE and DeviceAuthentication.
    /// # Errors
    /// Returns fixed shared-codec or local-bound errors.
    pub fn device_mac_transcript_bytes(&self) -> Result<EncodedCbor, ReaderError> {
        let limits = Limits::default()
            .with_output_bytes(MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES)
            .map_err(map_codec_error)?;
        encode(
            &ValueRef::Tag(ENCODED_CBOR_TAG, &ValueRef::Bytes(self.info())),
            Profile::preferred(),
            limits,
        )
        .map_err(map_codec_error)
    }

    /// Borrow the original components encoded as the untagged HPKE info array.
    #[must_use]
    pub fn info(&self) -> &[u8] {
        self.info.as_bytes()
    }
}

impl core::fmt::Debug for BoundEncryptedDocuments<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BoundEncryptedDocuments(REDACTED)")
    }
}
