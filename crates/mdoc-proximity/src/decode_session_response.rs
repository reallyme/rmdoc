// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ProximityTransport, ReaderSession, SessionControl, SessionError, SessionReply};
use mdoc_core::{
    EncodedProximityTranscript, ErrorReason, MAX_DEVICE_RESPONSE_ENCODED_BYTES, ReaderError,
    ResponseWireErrorReason, UnverifiedDeviceResponse, WireErrorReason,
};
use mdoc_crypto::{Aes256GcmProvider, Aes256Key};
use zeroize::ZeroizeOnDrop;

/// Protected response plaintext whose existing wire model and actual engagement
/// major were checked. Issuer/device authentication, trust, request/disclosure
/// binding and licence acceptance remain unverified. Control-only replies have
/// no DeviceResponse. The actual locally encoded transcript must stay alive.
///
/// A document view cannot escape its protected reply owner:
/// ```compile_fail
/// use mdoc_core::{ReaderError, UnverifiedDeviceResponse};
/// use mdoc_proximity::UnverifiedSessionResponse;
/// fn invalid_owner<'a>(
///     reply: UnverifiedSessionResponse<'a>,
/// ) -> Result<Option<UnverifiedDeviceResponse<'a>>, ReaderError> {
///     reply.device_response()
/// }
/// ```
pub struct UnverifiedSessionResponse<'a> {
    reply: SessionReply,
    transcript: &'a EncodedProximityTranscript<'a>,
}
impl ZeroizeOnDrop for UnverifiedSessionResponse<'_> {}
impl<'a> UnverifiedSessionResponse<'a> {
    /// Borrow the actual transcript used for session derivation and response interpretation.
    #[must_use]
    pub const fn transcript(&self) -> &'a EncodedProximityTranscript<'a> {
        self.transcript
    }
    /// Borrow protected transport evidence and unauthenticated control metadata.
    #[must_use]
    pub const fn session_reply(&self) -> &SessionReply {
        &self.reply
    }
    /// Borrow a complete unverified response view tied to this protected owner.
    /// Absence means no data field was delivered, never a fabricated empty response.
    /// # Errors
    /// Returns fixed schema/profile/resource or actual engagement-version failures.
    pub fn device_response(&self) -> Result<Option<UnverifiedDeviceResponse<'_>>, ReaderError> {
        decode_response(&self.reply, self.transcript)
    }
}
impl core::fmt::Debug for UnverifiedSessionResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedSessionResponse(REDACTED)")
    }
}

impl<'a, T: ProximityTransport> ReaderSession<'a, T> {
    /// Exchange an opaque request and check the received DeviceResponse before
    /// exposing plaintext or closing a peer-terminated channel. The response uses
    /// this actual transcript's encoding profile and engagement-major ceiling.
    /// Actual request schema/version/disclosure and document authentication are
    /// checked separately; the returned object remains explicitly unverified.
    /// # Errors
    /// Returns fixed session/response/control/native failures; rejected plaintext clears.
    pub fn request_response(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        encoded_request: &[u8],
        control: &mut dyn SessionControl,
    ) -> Result<UnverifiedSessionResponse<'a>, SessionError> {
        let (reply, transcript) =
            self.request_with_check(provider, encoded_request, control, |reply, transcript| {
                decode_response(reply, transcript)?;
                Ok(transcript)
            })?;
        Ok(UnverifiedSessionResponse { reply, transcript })
    }
}
fn decode_response<'r>(
    reply: &'r SessionReply,
    transcript: &EncodedProximityTranscript<'_>,
) -> Result<Option<UnverifiedDeviceResponse<'r>>, ReaderError> {
    let Some(plaintext) = reply.plaintext() else {
        return Ok(None);
    };
    let response = UnverifiedDeviceResponse::parse::<MAX_DEVICE_RESPONSE_ENCODED_BYTES>(
        plaintext.as_slice(),
        transcript.context().engagement().encoding_profile(),
    )?;
    // 2021 8.3.2.1.2.2 / DIS 10.3.2 constrain the response by communicated
    // versions. This boundary has the actual engagement, not a validated request
    // body: enforce only that ceiling/current support and preserve unknown minors.
    response
        .version()
        .ensure_major_not_newer_than(transcript.context().engagement().version())
        .map_err(|_| ResponseWireErrorReason::EngagementMajorExceeded)?;
    response.version().ensure_supported_major()?;
    Ok(Some(response))
}
pub(crate) fn report_cbor_failure(error: ReaderError) -> bool {
    // Session 11 describes CBOR/encoding rejection. Unsupported mechanisms,
    // semantic rules, resource limits and version policy retain their own
    // failures rather than being mislabeled as malformed CBOR on the channel.
    matches!(
        error.reason(),
        ErrorReason::Wire(
            WireErrorReason::MalformedCbor
                | WireErrorReason::EncodingRule
                | WireErrorReason::DuplicateKey
                | WireErrorReason::InvalidText
        )
    )
}
