// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_batch_error::BatchOperationError as Error;
use crate::{
    BatchVerificationProviders, FreshReaderOperation, ReaderRequest, complete_reader_request,
};
use mdoc_core::EncodedDeviceRequest;
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, DetachedMac0Provider, DetachedSign1Provider, HkdfSha256Provider,
    Mac256Key, P256KeyAgreementProvider, Sha2DigestProvider,
};
use mdoc_mdl::{MdlCredentialStatusProvider, MdlDrivingConstraintPolicy, MdlIssuerTrustProvider};
use mdoc_proximity::{
    NativeTransportFactory, ProximityTransport, ReaderSession, SessionControl,
    with_fresh_reader_session,
};
use mdoc_trust::IssuerTrustError;
use rmdoc_proto_codec::v1::{
    BatchVerificationErrorReason as Reason, RequestErrorReason, VerifyBatchRequest,
    VerifyBatchResponse, verify_batch_response::Outcome,
};
use rmdoc_proto_codec::{
    ProtectedProtobuf, RequestError, decode_batch_request_protobuf, with_encoded_request,
};

impl<F, P> FreshReaderOperation<'_, F, P>
where
    F: NativeTransportFactory,
    P: Aes256GcmProvider<Key = Aes256Key>
        + P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    /// Run one schema-owned aggregate request with a fresh session and the actual
    /// capture-bound channel. Validate the complete command and key/profile setup
    /// before entropy or native activation. Sample the trusted clock only after
    /// receiving the candidate and closing the channel. No partial batch escapes.
    pub fn verify_batch<T, S, C>(
        self,
        command: &VerifyBatchRequest,
        providers: BatchVerificationProviders<'_, T, S, C>,
        clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
    ) -> VerifyBatchResponse
    where
        T: MdlIssuerTrustProvider,
        S: MdlCredentialStatusProvider,
        C: MdlDrivingConstraintPolicy,
    {
        let outcome = with_command(command, |encoded| {
            let policy = crate::prepare_batch_command::prepare(command, encoded)?;
            prepare_providers(encoded, &providers)?;
            let profile = self.selection.context().engagement().encoding_profile();
            if crate::request_verified_document::check_request_profile(encoded, profile).is_err() {
                return Ok(Outcome::Failure(Reason::UnsupportedRequest.into()));
            }
            let crypto = self.crypto;
            let result = with_fresh_reader_session(
                self.selection,
                self.factory,
                self.crypto,
                self.entropy,
                self.control,
                |session, reader_key, control| {
                    run(
                        session,
                        encoded,
                        command,
                        &providers,
                        policy,
                        crypto,
                        Some(reader_key),
                        clock,
                        control,
                    )
                },
            );
            Ok(match result {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(error)) => Outcome::Failure(error.reason().into()),
                Err(_) => Outcome::Failure(Reason::SessionFailed.into()),
            })
        });
        VerifyBatchResponse {
            outcome: Some(outcome),
        }
    }
    /// Run the same aggregate operation from bounded binary Protobuf.
    /// # Errors
    /// Return fixed output allocation/encoding failures. Command, exchange,
    /// authentication and policy outcomes are encoded in the generated response.
    pub fn verify_batch_protobuf<T, S, C>(
        self,
        input: &[u8],
        providers: BatchVerificationProviders<'_, T, S, C>,
        clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
    ) -> Result<ProtectedProtobuf, RequestError>
    where
        T: MdlIssuerTrustProvider,
        S: MdlCredentialStatusProvider,
        C: MdlDrivingConstraintPolicy,
    {
        let Self {
            selection,
            factory,
            crypto,
            entropy,
            control,
        } = self;
        let response = match decode_batch_request_protobuf(input) {
            Ok(command) => FreshReaderOperation {
                selection,
                factory,
                crypto,
                entropy,
                control: &mut *control,
            }
            .verify_batch(&command, providers, clock),
            Err(error) => VerifyBatchResponse {
                outcome: Some(Outcome::InvalidRequest(error.reason().into())),
            },
        };
        crate::encode_batch_result::encode(response, control)
    }
}

/// Run an aggregate command on an already active, caller-owned reader session.
/// The reader key must be the actual agreement owner when DeviceMac is allowed.
/// Optional reader signers come from trusted deployment capabilities, never the
/// application message. Existing ISO bytes and exact session proof remain intact.
#[allow(
    clippy::too_many_arguments,
    reason = "active session, original command, trusted providers/key/clock and control are independent capabilities"
)]
pub fn verify_batch_request<T, P, I, S, C>(
    session: &mut ReaderSession<'_, T>,
    command: &VerifyBatchRequest,
    crypto: &P,
    providers: BatchVerificationProviders<'_, I, S, C>,
    reader_key: Option<&P::KeyPair>,
    clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
    control: &mut dyn SessionControl,
) -> VerifyBatchResponse
where
    T: ProximityTransport,
    P: Aes256GcmProvider<Key = Aes256Key>
        + P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
    I: MdlIssuerTrustProvider,
    S: MdlCredentialStatusProvider,
    C: MdlDrivingConstraintPolicy,
{
    let outcome = with_command(command, |encoded| {
        let policy = crate::prepare_batch_command::prepare(command, encoded)?;
        prepare_providers(encoded, &providers)?;
        Ok(
            match run(
                session, encoded, command, &providers, policy, crypto, reader_key, clock, control,
            ) {
                Ok(outcome) => outcome,
                Err(error) => Outcome::Failure(error.reason().into()),
            },
        )
    });
    VerifyBatchResponse {
        outcome: Some(outcome),
    }
}

fn with_command(
    command: &VerifyBatchRequest,
    run: impl FnOnce(&EncodedDeviceRequest<'_>) -> Result<Outcome, RequestError>,
) -> Outcome {
    let Some(selection) = command.selection.as_option() else {
        return Outcome::InvalidRequest(RequestErrorReason::InvalidSelection.into());
    };
    match with_encoded_request(selection, run) {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(error)) | Err(error) => Outcome::InvalidRequest(error.reason().into()),
    }
}
fn prepare_providers<T, S, C>(
    request: &EncodedDeviceRequest<'_>,
    providers: &BatchVerificationProviders<'_, T, S, C>,
) -> Result<(), RequestError> {
    if providers.profiles.len() != request.plan().documents().len()
        || providers.issuer_suites.is_empty()
        || providers.recipients.len() > request.plan().documents().len()
    {
        return Err(RequestErrorReason::InvalidMetadata.into());
    }
    for (index, recipient) in providers.recipients.iter().enumerate() {
        if providers
            .recipients
            .iter()
            .take(index)
            .any(|p| p.request_id == recipient.request_id)
        {
            return Err(RequestErrorReason::InvalidReference.into());
        }
        let parameters = request
            .information()
            .and_then(|info| {
                info.documents()
                    .iter()
                    .find(|doc| doc.document_id() == recipient.request_id)
            })
            .and_then(mdoc_core::DocumentRequestInfo::response_encryption)
            .ok_or(RequestErrorReason::InvalidReference)?;
        recipient
            .key
            .validate_parameters(parameters)
            .map_err(|_| RequestErrorReason::InvalidMetadata)?;
    }
    if let Some(info) = request.information() {
        for doc in info.documents() {
            if doc.response_encryption().is_some()
                && !providers
                    .recipients
                    .iter()
                    .any(|key| key.request_id == doc.document_id())
            {
                return Err(RequestErrorReason::InvalidMetadata.into());
            }
        }
    }
    Ok(())
}
#[allow(
    clippy::too_many_arguments,
    reason = "request and command owners remain distinct from trusted capabilities and the active session"
)]
fn run<T, P, I, S, C>(
    session: &mut ReaderSession<'_, T>,
    encoded: &EncodedDeviceRequest<'_>,
    command: &VerifyBatchRequest,
    providers: &BatchVerificationProviders<'_, I, S, C>,
    policy: mdoc_verifier::RequestCoveragePolicy,
    crypto: &P,
    reader_key: Option<&P::KeyPair>,
    clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
    control: &mut dyn SessionControl,
) -> Result<Outcome, Error>
where
    T: ProximityTransport,
    P: Aes256GcmProvider<Key = Aes256Key>
        + P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
    I: MdlIssuerTrustProvider,
    S: MdlCredentialStatusProvider,
    C: MdlDrivingConstraintPolicy,
{
    if let Some(authentication) = providers.reader_authentication.as_ref() {
        let signed = session.authenticate_request(
            encoded,
            authentication.signers,
            authentication.signing_time,
        )?;
        let complete = complete_reader_request(
            session,
            ReaderRequest::Authenticated(&signed),
            crypto,
            control,
        )?;
        complete.with_response(control, |delivery, control| {
            crate::verify_batch_delivery::verify(
                &delivery,
                command,
                providers,
                policy,
                crypto,
                reader_key,
                clock()?,
                control,
            )
        })?
    } else {
        let complete =
            complete_reader_request(session, ReaderRequest::Unsigned(encoded), crypto, control)?;
        complete.with_response(control, |delivery, control| {
            crate::verify_batch_delivery::verify(
                &delivery,
                command,
                providers,
                policy,
                crypto,
                reader_key,
                clock()?,
                control,
            )
        })?
    }
}

/// Run the active-session aggregate operation from a bounded binary command.
/// # Errors
/// Return fixed protected-output allocation/encoding failures. All command,
/// authentication, policy and interruption outcomes use the generated response.
#[allow(
    clippy::too_many_arguments,
    reason = "the active session and independently owned deployment capabilities remain explicit"
)]
pub fn verify_batch_request_protobuf<T, P, I, S, C>(
    session: &mut ReaderSession<'_, T>,
    input: &[u8],
    crypto: &P,
    providers: BatchVerificationProviders<'_, I, S, C>,
    reader_key: Option<&P::KeyPair>,
    clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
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
    I: MdlIssuerTrustProvider,
    S: MdlCredentialStatusProvider,
    C: MdlDrivingConstraintPolicy,
{
    let response = match decode_batch_request_protobuf(input) {
        Ok(command) => verify_batch_request(
            session, &command, crypto, providers, reader_key, clock, control,
        ),
        Err(error) => VerifyBatchResponse {
            outcome: Some(Outcome::InvalidRequest(error.reason().into())),
        },
    };
    crate::encode_batch_result::encode(response, control)
}
