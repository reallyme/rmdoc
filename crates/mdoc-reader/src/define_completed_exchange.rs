// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ExchangeError;
use mdoc_core::{EncodedDeviceRequest, EncodedProximityTranscript, UnverifiedDeviceResponse};
use mdoc_proximity::{
    SessionControl, SessionError, UnverifiedEncryptedSessionResponse, UnverifiedSessionResponse,
};
use zeroize::ZeroizeOnDrop;

pub(crate) enum ReceivedResponse<'a> {
    Plain(UnverifiedSessionResponse<'a>),
    Draft(UnverifiedEncryptedSessionResponse<'a>),
}
// Both variants own protected replies whose existing destructors clear plaintext.
impl ZeroizeOnDrop for ReceivedResponse<'_> {}
impl<'a> ReceivedResponse<'a> {
    pub(crate) fn transcript(&self) -> &'a EncodedProximityTranscript<'a> {
        match self {
            Self::Plain(reply) => reply.transcript(),
            Self::Draft(reply) => reply.transcript(),
        }
    }
    pub(crate) fn session_reply(&self) -> &mdoc_proximity::SessionReply {
        match self {
            Self::Plain(reply) => reply.session_reply(),
            Self::Draft(reply) => reply.session_reply(),
        }
    }
    pub(crate) fn response(&self) -> Result<UnverifiedDeviceResponse<'_>, ExchangeError> {
        match self {
            Self::Plain(reply) => reply.device_response()?,
            Self::Draft(reply) => reply.device_response()?,
        }
        .ok_or(ExchangeError::NoResponse)
    }
}

/// Single-use protected reply after a typed request exchange and successful channel
/// teardown. Credential authentication remains required. Native send completion
/// and session AEAD establish local exchange evidence, never peer consent.
///
/// The response cannot escape its protected exchange owner:
/// ```compile_fail
/// use mdoc_proximity::SessionControl;
/// use mdoc_reader::CompletedReaderExchange;
/// fn escape(exchange: CompletedReaderExchange<'_>, control: &mut dyn SessionControl) {
///     let _view = exchange.with_response(control, |response, _| response);
/// }
/// ```
/// The exchange cannot be delivered twice:
/// ```compile_fail
/// use mdoc_proximity::SessionControl;
/// use mdoc_reader::CompletedReaderExchange;
/// fn duplicate(exchange: CompletedReaderExchange<'_>, control: &mut dyn SessionControl) {
///     let _ = exchange.with_response(control, |_, _| ());
///     let _ = exchange.with_response(control, |_, _| ());
/// }
/// ```
pub struct CompletedReaderExchange<'a> {
    pub(crate) request: &'a EncodedDeviceRequest<'a>,
    pub(crate) received: ReceivedResponse<'a>,
}
impl ZeroizeOnDrop for CompletedReaderExchange<'_> {}
impl CompletedReaderExchange<'_> {
    /// Consume the exchange once and expose its exact response owner in one scope.
    /// Check interruption after parsing and before calling application code. Final
    /// batch binding checks control again after its authentication/profile work.
    /// # Errors
    /// Return fixed wire, absent-response or trusted-control failures.
    pub fn with_response<R>(
        self,
        control: &mut dyn SessionControl,
        consume: impl for<'r> FnOnce(DeliveredReaderResponse<'r>, &mut dyn SessionControl) -> R,
    ) -> Result<R, ExchangeError> {
        control.check().map_err(SessionError::from)?;
        let response = self.received.response()?;
        control.check().map_err(SessionError::from)?;
        Ok(consume(
            DeliveredReaderResponse {
                request: self.request,
                transcript: self.received.transcript(),
                response,
            },
            control,
        ))
    }
}

/// Original request, original outer response and actual session after teardown.
/// This opaque capability cannot be constructed from serialized application data.
pub struct DeliveredReaderResponse<'a> {
    request: &'a EncodedDeviceRequest<'a>,
    transcript: &'a EncodedProximityTranscript<'a>,
    response: UnverifiedDeviceResponse<'a>,
}
impl ZeroizeOnDrop for DeliveredReaderResponse<'_> {}
impl<'a> DeliveredReaderResponse<'a> {
    /// Borrow the actual request whose bytes were sent on this channel.
    #[must_use]
    pub const fn request(&self) -> &'a EncodedDeviceRequest<'a> {
        self.request
    }
    /// Borrow the transcript actually used for this exchange's session keys.
    #[must_use]
    pub const fn transcript(&self) -> &'a EncodedProximityTranscript<'a> {
        self.transcript
    }
    /// Borrow the original outer response. Parse document views and bind HPKE
    /// openings to this exact owner when composing verification and acceptance.
    #[must_use]
    pub const fn response(&self) -> &UnverifiedDeviceResponse<'a> {
        &self.response
    }
}
impl core::fmt::Debug for CompletedReaderExchange<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CompletedReaderExchange(REDACTED)")
    }
}
impl core::fmt::Debug for DeliveredReaderResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeliveredReaderResponse(REDACTED)")
    }
}
