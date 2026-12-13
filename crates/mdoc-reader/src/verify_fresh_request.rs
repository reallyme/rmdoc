// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ExchangeVerification;
use crate::request_verified_document::{check_request_profile, check_supported_request};
use crate::verify_sdk_request::{
    encode_sdk_outcome, failure, verify_encoded_request, with_sdk_outcome,
};
use mdoc_core::EncodedDeviceRequest;
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, DetachedMac0Provider, DetachedSign1Provider, EntropySource,
    HkdfSha256Provider, Mac256Key, P256KeyAgreementProvider, Sha2DigestProvider,
};
use mdoc_proximity::{
    NativeTransportFactory, ReaderSession, ReaderTransportPlan, SessionControl,
    with_fresh_reader_session,
};
use mdoc_trust::IssuerTrustError;
use mdoc_verifier::ProximityDocumentVerification;
use rmdoc_proto_codec::v1::{
    EncodeRequest, VerificationErrorReason, VerifyResponse, verify_response::Outcome,
};
use rmdoc_proto_codec::{ProtectedProtobuf, RequestError};
use ssi_trust::TrustConfig;

/// Borrowed integration inputs for one SDK-driven proximity transaction.
/// The embedding application supplies a capture-bound transport plan and
/// trusted providers. Its transport must honor the controller while blocked.
pub struct FreshReaderOperation<'a, F, P> {
    /// Plan selected from the actual QR or NFC acquisition.
    pub selection: &'a ReaderTransportPlan<'a>,
    /// Native channel configuration and creation.
    pub factory: &'a mut F,
    /// Cryptographic provider for key agreement, session and device verification.
    pub crypto: &'a P,
    /// Trusted entropy for the fresh reader agreement key.
    pub entropy: &'a mut dyn EntropySource,
    /// Trusted cancellation and deadline control for the full operation.
    pub control: &'a mut dyn SessionControl,
}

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
    /// Validate one generated SDK command before opening a fresh session, then
    /// close the channel and return only authenticated requested disclosures.
    /// The command is unsigned. The deployment supplies an explicit issuer
    /// policy, including time and status, and builds the SSI trust configuration
    /// at the candidate signed time selected by the verifier.
    pub fn verify(
        self,
        request: &EncodeRequest,
        policy: ProximityDocumentVerification<'_>,
        configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    ) -> VerifyResponse {
        let crypto = self.crypto;
        with_sdk_outcome(request, |encoded| {
            self.run(encoded, |session, reader_key, control| {
                verify_encoded_request(
                    session,
                    encoded,
                    crypto,
                    ExchangeVerification {
                        document: policy,
                        reader_key: Some(reader_key),
                    },
                    configure_trust,
                    control,
                )
            })
        })
    }

    /// Run the same verification from the SDK's binary Protobuf request.
    /// The protected serialized response contains the generated outcome.
    /// # Errors
    /// Returns fixed result allocation or encoding failures. Invalid commands,
    /// session failures and authentication failures are encoded in the result.
    pub fn verify_protobuf(
        self,
        request: &[u8],
        policy: ProximityDocumentVerification<'_>,
        configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    ) -> Result<ProtectedProtobuf, RequestError> {
        encode_sdk_outcome(request, |request| {
            self.verify(request, policy, configure_trust)
        })
    }

    pub(crate) fn run(
        self,
        encoded: &EncodedDeviceRequest<'_>,
        run: impl for<'s> FnOnce(
            &mut ReaderSession<'s, F::Transport>,
            &P::KeyPair,
            &mut dyn SessionControl,
        ) -> Outcome,
    ) -> Outcome {
        let profile = self.selection.context().engagement().encoding_profile();
        // Keep request validation ahead of entropy and native activation. This
        // also prevents unsupported metadata from reaching a holder or transport.
        if let Err(error) =
            check_supported_request(encoded).and_then(|()| check_request_profile(encoded, profile))
        {
            return failure(error);
        }
        let result = with_fresh_reader_session(
            self.selection,
            self.factory,
            self.crypto,
            self.entropy,
            self.control,
            run,
        );
        match result {
            Ok(outcome) => outcome,
            Err(_) => Outcome::Failure(VerificationErrorReason::SessionFailed.into()),
        }
    }
}
