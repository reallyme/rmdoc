// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ExchangeError, ExchangeVerification, ReaderRequest, VerifiedDocument, VerifiedResponse,
    request_verified_document,
};
use mdoc_core::{DeviceAuthenticationKind, DisclosureOrigin, EncodedDeviceRequest};
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, DetachedMac0Provider, DetachedSign1Provider, HkdfSha256Provider,
    Mac256Key, P256KeyAgreementProvider, Sha2DigestProvider,
};
use mdoc_proximity::{ProximityTransport, ReaderSession, SessionControl, SessionErrorReason};
use mdoc_trust::IssuerTrustError;
use rmdoc_proto_codec::v1::{
    DeviceProof, DisclosureSource, DocumentAbsenceReason, EncodeRequest,
    VerificationErrorReason as Reason, VerifiedDisclosure, VerifiedDocument as SdkDocument,
    VerifyResponse, verify_response::Outcome,
};
use rmdoc_proto_codec::{
    ProtectedProtobuf, RequestError, decode_request_protobuf, encode_verification_protobuf,
    with_encoded_request,
};
use ssi_trust::TrustConfig;
use zeroize::Zeroizing;

/// Send a versioned SDK request in the active session and return a generated
/// Protobuf result. Only verified values selected by the request are copied.
/// The response's generated guarded fields clear when the caller drops them.
pub fn verify_sdk_request<T, P>(
    session: &mut ReaderSession<'_, T>,
    request: &EncodeRequest,
    provider: &P,
    policy: ExchangeVerification<'_, P::KeyPair>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    control: &mut dyn SessionControl,
) -> VerifyResponse
where
    T: ProximityTransport,
    P: Aes256GcmProvider<Key = Aes256Key>
        + P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    with_sdk_outcome(request, |encoded| {
        verify_encoded_request(session, encoded, provider, policy, configure_trust, control)
    })
}

/// Verify a binary SDK selection and encode the typed verification outcome.
/// The input is decoded with the same limits as the SDK request encoder.
/// # Errors
/// Returns a fixed output allocation or serialization error. Request, exchange
/// and authentication failures are represented by the generated response.
pub fn verify_sdk_request_protobuf<T, P>(
    session: &mut ReaderSession<'_, T>,
    request: &[u8],
    provider: &P,
    policy: ExchangeVerification<'_, P::KeyPair>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    control: &mut dyn SessionControl,
) -> Result<ProtectedProtobuf, RequestError>
where
    T: ProximityTransport,
    P: Aes256GcmProvider<Key = Aes256Key>
        + P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    encode_sdk_outcome(request, |request| {
        verify_sdk_request(session, request, provider, policy, configure_trust, control)
    })
}

pub(crate) fn encode_sdk_outcome(
    request: &[u8],
    run: impl FnOnce(&EncodeRequest) -> VerifyResponse,
) -> Result<ProtectedProtobuf, RequestError> {
    let response = match decode_request_protobuf(request) {
        Ok(request) => run(&request),
        Err(error) => VerifyResponse {
            outcome: Some(Outcome::InvalidRequest(error.reason().into())),
        },
    };
    encode_verification_protobuf(&response)
}

pub(crate) fn with_sdk_outcome(
    request: &EncodeRequest,
    run: impl FnOnce(&EncodedDeviceRequest<'_>) -> Outcome,
) -> VerifyResponse {
    let outcome = with_encoded_request(request, run)
        .unwrap_or_else(|error| Outcome::InvalidRequest(error.reason().into()));
    VerifyResponse {
        outcome: Some(outcome),
    }
}

pub(crate) fn verify_encoded_request<T, P>(
    session: &mut ReaderSession<'_, T>,
    encoded: &EncodedDeviceRequest<'_>,
    provider: &P,
    policy: ExchangeVerification<'_, P::KeyPair>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    control: &mut dyn SessionControl,
) -> Outcome
where
    T: ProximityTransport,
    P: Aes256GcmProvider<Key = Aes256Key>
        + P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    sdk_outcome(request_verified_document(
        session,
        ReaderRequest::Unsigned(encoded),
        provider,
        policy,
        configure_trust,
        control,
        |verified| project(&verified),
    ))
}

pub(crate) fn sdk_outcome(
    result: Result<VerifiedResponse<Result<SdkDocument, Reason>>, ExchangeError>,
) -> Outcome {
    match result {
        Err(error) => failure(error),
        Ok(VerifiedResponse::Document(Ok(document))) => Outcome::Verified(document),
        Ok(VerifiedResponse::Document(Err(reason))) => Outcome::Failure(reason.into()),
        Ok(VerifiedResponse::NoDocument) => {
            Outcome::NoDocument(DocumentAbsenceReason::NotDisclosed.into())
        }
    }
}

pub(crate) fn failure(error: ExchangeError) -> Outcome {
    Outcome::Failure(map_error(error).into())
}

pub(crate) fn project(document: &VerifiedDocument<'_>) -> Result<SdkDocument, Reason> {
    let proof = match document.device_authentication() {
        DeviceAuthenticationKind::Signature => DeviceProof::Signature,
        DeviceAuthenticationKind::Mac => DeviceProof::Mac,
    };
    let undisclosed_element_count =
        u32::try_from(document.undisclosed_element_count()).map_err(|_| Reason::InvalidDocument)?;
    let mut disclosures = Vec::new();
    disclosures
        .try_reserve_exact(document.disclosures().count())
        .map_err(|_| Reason::AllocationFailed)?;
    for item in document.disclosures() {
        let kind = match item.origin() {
            DisclosureOrigin::Issuer => DisclosureSource::Issuer,
            DisclosureOrigin::Device => DisclosureSource::Device,
        };
        disclosures.push(VerifiedDisclosure {
            namespace: copy_text(item.namespace())?.into(),
            identifier: copy_text(item.identifier())?.into(),
            source: kind.into(),
            value_cbor: copy_bytes(item.value_cbor())?.into(),
        });
    }
    Ok(SdkDocument {
        device_proof: proof.into(),
        undisclosed_element_count,
        disclosures: disclosures.into(),
    })
}

fn copy_text(text: &str) -> Result<String, Reason> {
    let mut protected = Zeroizing::new(String::new());
    protected
        .try_reserve_exact(text.len())
        .map_err(|_| Reason::AllocationFailed)?;
    protected.push_str(text);
    Ok(core::mem::take(&mut *protected))
}

fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>, Reason> {
    let mut protected = Zeroizing::new(Vec::new());
    protected
        .try_reserve_exact(bytes.len())
        .map_err(|_| Reason::AllocationFailed)?;
    protected.extend_from_slice(bytes);
    Ok(core::mem::take(&mut *protected))
}

fn map_error(error: ExchangeError) -> Reason {
    match error {
        // The channel authenticated the plaintext before its DeviceResponse was checked.
        ExchangeError::Session(error)
            if matches!(error.reason(), SessionErrorReason::Response(_)) =>
        {
            Reason::InvalidDocument
        }
        ExchangeError::Session(_)
        | ExchangeError::NoResponse
        | ExchangeError::PeerSessionFailure(_) => Reason::SessionFailed,
        ExchangeError::Wire(_) | ExchangeError::DeliveryContextMismatch => Reason::InvalidDocument,
        ExchangeError::Verification(_) | ExchangeError::IssuerProvisioning(_) => {
            Reason::AuthenticationFailed
        }
        ExchangeError::UnsupportedRequest | ExchangeError::SessionProfileMismatch => {
            Reason::UnsupportedRequest
        }
        ExchangeError::AmbiguousResponse => Reason::AmbiguousResponse,
        ExchangeError::HolderStatus(_) => Reason::HolderRejectedRequest,
    }
}
