// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ProximityTransport, ReaderSession, SessionControl, SessionError, SessionReply};
use mdoc_core::{
    BoundEncryptedDocuments, DocumentEncryptionErrorReason, EncodedDeviceRequest,
    EncodedProximityTranscript, IsoEncodingProfile, MAX_DEVICE_RESPONSE_ENCODED_BYTES,
    MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES, ProtocolVersion, ReaderError, RequestPlanProfile,
    ResponseWireErrorReason, UnverifiedDeviceResponse,
};
use mdoc_crypto::{Aes256GcmProvider, Aes256Key};
use zeroize::ZeroizeOnDrop;

/// Session-authenticated transport reply with draft encrypted-group wire checks.
/// Final credential authentication and optional HPKE opening remain explicit.
pub struct UnverifiedEncryptedSessionResponse<'a> {
    reply: SessionReply,
    request: &'a EncodedDeviceRequest<'a>,
    transcript: &'a EncodedProximityTranscript<'a>,
}

impl ZeroizeOnDrop for UnverifiedEncryptedSessionResponse<'_> {}

impl<'a> UnverifiedEncryptedSessionResponse<'a> {
    /// Borrow the original transport reply and its termination/control metadata.
    #[must_use]
    pub const fn session_reply(&self) -> &SessionReply {
        &self.reply
    }

    /// Borrow the actual sent DeviceRequest.
    #[must_use]
    pub const fn request(&self) -> &'a EncodedDeviceRequest<'a> {
        self.request
    }

    /// Borrow the actual session transcript for binding document HPKE groups.
    #[must_use]
    pub const fn transcript(&self) -> &'a EncodedProximityTranscript<'a> {
        self.transcript
    }

    /// Borrow the encrypted-aware response, or absence on control-only replies.
    /// # Errors
    /// Returns fixed wire-model or resource reasons.
    pub fn device_response(&self) -> Result<Option<UnverifiedDeviceResponse<'_>>, ReaderError> {
        parse(&self.reply)
    }
}

impl<'session, T: ProximityTransport> ReaderSession<'session, T> {
    /// Send the typed draft request, preserving encrypted groups and requiring their
    /// references to select parameters from that exact request.
    /// # Errors
    /// Returns fixed profile, session, wire or group-binding failures.
    pub fn request_response_with_encryption<'a>(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        request: &'a EncodedDeviceRequest<'a>,
        control: &mut dyn SessionControl,
    ) -> Result<UnverifiedEncryptedSessionResponse<'a>, SessionError>
    where
        'session: 'a,
    {
        let context = self.active_transcript()?.context();
        if request.plan().profile() != RequestPlanProfile::Edition2Draft
            || context.engagement().encoding_profile() != IsoEncodingProfile::Edition2Draft
        {
            return Err(
                ReaderError::from(DocumentEncryptionErrorReason::DraftProfileRequired).into(),
            );
        }
        let (reply, transcript) = self.request_with_check(
            provider,
            request.as_encoded(),
            control,
            |reply, transcript| {
                if let Some(response) = parse(reply)? {
                    response.version().ensure_supported_major()?;
                    response
                        .version()
                        .ensure_major_not_newer_than(transcript.context().engagement().version())
                        .map_err(|_| ResponseWireErrorReason::EngagementMajorExceeded)?;
                    response
                        .version()
                        .ensure_major_not_newer_than(ProtocolVersion::parse(
                            request.wire_version(),
                        )?)
                        .map_err(|_| ResponseWireErrorReason::RequestMajorExceeded)?;
                    for position in 0..response.encrypted_document_count() {
                        BoundEncryptedDocuments::bind::<MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES>(
                            request, &response, transcript, position,
                        )?;
                    }
                }
                Ok(transcript)
            },
        )?;
        Ok(UnverifiedEncryptedSessionResponse {
            reply,
            request,
            transcript,
        })
    }
}

fn parse(reply: &SessionReply) -> Result<Option<UnverifiedDeviceResponse<'_>>, ReaderError> {
    reply
        .plaintext()
        .map(|data| {
            UnverifiedDeviceResponse::parse_with_encrypted_documents::<
                MAX_DEVICE_RESPONSE_ENCODED_BYTES,
            >(data.as_slice())
        })
        .transpose()
}

impl core::fmt::Debug for UnverifiedEncryptedSessionResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedEncryptedSessionResponse(REDACTED)")
    }
}
