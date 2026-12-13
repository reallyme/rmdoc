// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ExchangeError, ExchangeVerification, ReaderRequest, VerifiedDocument, VerifiedResponse,
};
use mdoc_core::{
    DocumentRequestId, EncodedDeviceRequest, EncodedProximityTranscript, IsoEncodingProfile,
    ProtocolVersion, ResponseDocument, ResponseStatus, SessionStatusKind,
    UnverifiedDisclosureMatch, match_document_disclosures,
};
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, DetachedMac0Provider, DetachedSign1Provider, HkdfSha256Provider,
    Mac256Key, P256KeyAgreementProvider, Sha2DigestProvider,
};
use mdoc_proximity::{
    ProximityTransport, ReaderSession, ReaderSessionState, SessionControl, SessionError,
};
use mdoc_trust::IssuerTrustError;
use mdoc_verifier::with_verified_proximity_document;
use ssi_trust::TrustConfig;

/// Send one indexed plain-document request and deliver only a verified result.
/// This single-exchange operation finishes the channel before invoking the
/// callback. The callback may project bounded disclosed values for the caller
/// while the protected response and issuer evidence are alive.
/// # Errors
/// Returns typed request, transport, control, device-response, wire or verification failures.
pub fn request_verified_document<T, P, R>(
    session: &mut ReaderSession<'_, T>,
    request: ReaderRequest<'_>,
    provider: &P,
    policy: ExchangeVerification<'_, P::KeyPair>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    control: &mut dyn SessionControl,
    consume: impl for<'a> FnOnce(VerifiedDocument<'a>) -> R,
) -> Result<VerifiedResponse<R>, ExchangeError>
where
    T: ProximityTransport,
    P: Aes256GcmProvider<Key = Aes256Key>
        + P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    receive_document(session, request, provider, control, |received, control| {
        received.verify(provider, policy, configure_trust, control, consume)
    })
}

pub(crate) fn receive_document<T, R>(
    session: &mut ReaderSession<'_, T>,
    request: ReaderRequest<'_>,
    provider: &impl Aes256GcmProvider<Key = Aes256Key>,
    control: &mut dyn SessionControl,
    verify: impl FnOnce(ReceivedDocument<'_>, &mut dyn SessionControl) -> Result<R, ExchangeError>,
) -> Result<VerifiedResponse<R>, ExchangeError>
where
    T: ProximityTransport,
{
    let encoding = request.encoding();
    let id = DocumentRequestId::new(0);
    check_supported_request(encoding)?;
    let session_profile = session
        .active_transcript()?
        .context()
        .engagement()
        .encoding_profile();
    check_request_profile(encoding, session_profile)?;
    let response = match request {
        ReaderRequest::Unsigned(request) if !request.has_reader_authentication() => {
            session.request_response(provider, request.as_encoded(), control)?
        }
        ReaderRequest::Unsigned(_) => return Err(ExchangeError::UnsupportedRequest),
        ReaderRequest::Authenticated(request) => {
            session.request_authenticated_response(provider, request, control)?
        }
    };
    if !matches!(session.state(), ReaderSessionState::Closed(_)) {
        session.finish(control)?;
    }
    control.check().map_err(SessionError::from)?;
    if let Some(
        status @ (SessionStatusKind::SessionEncryptionError | SessionStatusKind::CborDecodingError),
    ) = response.session_reply().peer_status()
    {
        return Err(ExchangeError::PeerSessionFailure(status));
    }
    let root = response
        .device_response()?
        .ok_or(ExchangeError::NoResponse)?;
    if root.status() != ResponseStatus::NormalProcessing {
        return Err(ExchangeError::HolderStatus(root.status()));
    }
    root.version()
        .ensure_major_not_newer_than(ProtocolVersion::parse(encoding.wire_version())?)?;
    if root.document_count() > 1 {
        return Err(ExchangeError::AmbiguousResponse);
    }
    let Some(document) = root.document_at(0)? else {
        return Ok(VerifiedResponse::NoDocument);
    };
    let disclosures = match_document_disclosures(encoding, id, &document)?;
    let project = verify(
        ReceivedDocument {
            document: &document,
            transcript: response.transcript(),
            disclosures: &disclosures,
        },
        control,
    )?;
    Ok(VerifiedResponse::Document(project))
}

pub(crate) struct ReceivedDocument<'a> {
    document: &'a ResponseDocument<'a>,
    transcript: &'a EncodedProximityTranscript<'a>,
    disclosures: &'a UnverifiedDisclosureMatch<'a>,
}

impl ReceivedDocument<'_> {
    pub(crate) fn verify<P, R>(
        self,
        provider: &P,
        policy: ExchangeVerification<'_, P::KeyPair>,
        configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
        control: &mut dyn SessionControl,
        consume: impl for<'a> FnOnce(VerifiedDocument<'a>) -> R,
    ) -> Result<R, ExchangeError>
    where
        P: P256KeyAgreementProvider
            + Sha2DigestProvider
            + HkdfSha256Provider
            + DetachedSign1Provider
            + DetachedMac0Provider<Key = Mac256Key>,
    {
        let verified = with_verified_proximity_document(
            self.document,
            self.transcript,
            provider,
            policy.document,
            policy.reader_key,
            configure_trust,
            |content, mechanism| {
                control.check().map_err(SessionError::from)?;
                Ok::<_, SessionError>(consume(VerifiedDocument {
                    content,
                    disclosures: self.disclosures,
                    mechanism,
                }))
            },
        )??;
        Ok(verified)
    }
}

pub(crate) fn check_supported_request(
    encoding: &EncodedDeviceRequest<'_>,
) -> Result<(), ExchangeError> {
    if encoding.plan().documents().len() != 1
        || encoding.plan().use_cases().is_some()
        || encoding.information().is_some_and(|info| {
            info.documents().iter().any(|doc| {
                doc.options().issuer_identifiers.is_some() || doc.response_encryption().is_some()
            })
        })
    {
        return Err(ExchangeError::UnsupportedRequest);
    }
    Ok(())
}

pub(crate) fn check_request_profile(
    encoding: &EncodedDeviceRequest<'_>,
    selected_profile: IsoEncodingProfile,
) -> Result<(), ExchangeError> {
    if selected_profile != encoding.plan().profile().encoding_profile() {
        return Err(ExchangeError::SessionProfileMismatch);
    }
    Ok(())
}
