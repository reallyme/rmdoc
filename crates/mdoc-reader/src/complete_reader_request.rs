// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_completed_exchange::ReceivedResponse;
use crate::{CompletedReaderExchange, ExchangeError, ReaderRequest};
use mdoc_core::{IsoEncodingProfile, ProtocolVersion, ResponseStatus, SessionStatusKind};
use mdoc_crypto::{Aes256GcmProvider, Aes256Key};
use mdoc_proximity::{
    ProximityTransport, ReaderSession, ReaderSessionState, SessionControl, SessionError,
};

/// Send one typed request, receive its protected reply and finish this channel.
/// Supports ordered batches/use cases and draft encrypted groups without changing
/// their ISO bytes. Unsigned input cannot smuggle attached reader authentication;
/// signed input must come from the actual session's signing operation.
///
/// The returned owner establishes local request/response provenance. It does not
/// authenticate credentials or establish peer consent, holder liveness or policy
/// acceptance. Authentication must use the subsequently scoped original response.
/// # Errors
/// Return fixed preflight, session, control, close, version or device-response failures.
pub fn complete_reader_request<'a, 'session, T: ProximityTransport>(
    session: &mut ReaderSession<'session, T>,
    request: ReaderRequest<'a>,
    provider: &impl Aes256GcmProvider<Key = Aes256Key>,
    control: &mut dyn SessionControl,
) -> Result<CompletedReaderExchange<'a>, ExchangeError>
where
    'session: 'a,
{
    let encoding = request.encoding();
    let profile = session
        .active_transcript()?
        .context()
        .engagement()
        .encoding_profile();
    crate::request_verified_document::check_request_profile(encoding, profile)?;
    let received = match (profile, request) {
        (_, ReaderRequest::Unsigned(request)) if request.has_reader_authentication() => {
            return Err(ExchangeError::UnsupportedRequest);
        }
        (IsoEncodingProfile::Iso2021, ReaderRequest::Unsigned(request)) => ReceivedResponse::Plain(
            session.request_response(provider, request.as_encoded(), control)?,
        ),
        (IsoEncodingProfile::Edition2Draft, ReaderRequest::Unsigned(request)) => {
            ReceivedResponse::Draft(
                session.request_response_with_encryption(provider, request, control)?,
            )
        }
        (IsoEncodingProfile::Iso2021, ReaderRequest::Authenticated(request)) => {
            ReceivedResponse::Plain(
                session.request_authenticated_response(provider, request, control)?,
            )
        }
        (IsoEncodingProfile::Edition2Draft, ReaderRequest::Authenticated(request)) => {
            ReceivedResponse::Draft(
                session
                    .request_authenticated_response_with_encryption(provider, request, control)?,
            )
        }
    };
    // A successful receipt must follow successful terminal native release, even
    // when later device status or version checks reject this particular response.
    if !matches!(session.state(), ReaderSessionState::Closed(_)) {
        session.finish(control)?;
    }
    control.check().map_err(SessionError::from)?;
    if let Some(
        status @ (SessionStatusKind::SessionEncryptionError | SessionStatusKind::CborDecodingError),
    ) = received.session_reply().peer_status()
    {
        return Err(ExchangeError::PeerSessionFailure(status));
    }
    let root = received.response()?;
    if root.status() != ResponseStatus::NormalProcessing {
        return Err(ExchangeError::HolderStatus(root.status()));
    }
    root.version()
        .ensure_major_not_newer_than(ProtocolVersion::parse(encoding.wire_version())?)?;
    drop(root);
    control.check().map_err(SessionError::from)?;
    Ok(CompletedReaderExchange {
        request: encoding,
        received,
    })
}
