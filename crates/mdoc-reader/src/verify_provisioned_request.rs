// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::request_verified_document::{ReceivedDocument, receive_document};
use crate::verify_sdk_request::{encode_sdk_outcome, project, sdk_outcome, with_sdk_outcome};
use crate::{ExchangeError, ExchangeVerification, FreshReaderOperation, ReaderRequest};
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, DetachedMac0Provider, DetachedSign1Provider, HkdfSha256Provider,
    Mac256Key, P256KeyAgreementProvider, Sha2DigestProvider, Sign1Limits, Sign1Suite,
};
use mdoc_proximity::{NativeTransportFactory, SessionControl};
use mdoc_trust::{IssuerTrustError, IssuerTrustProvision, SsiCertificateSignatures};
use mdoc_verifier::{IssuerVerification, ProximityDocumentVerification};
use rmdoc_proto_codec::v1::{VerificationErrorReason, VerifiedDocument as SdkDocument};
use rmdoc_proto_codec::{ProtectedProtobuf, RequestError};

/// Deployment-provisioned issuer inputs and device proof requirements for one session.
pub struct ProvisionedProximityVerification<'a> {
    /// Owned issuer anchors, PKIX policy and authoritative SSI status providers.
    pub issuer: IssuerTrustProvision<'a>,
    /// Allowlist of exact ISO device signature suites.
    pub device_suites: &'a [Sign1Suite],
    /// Local COSE input bounds.
    pub device_limits: Sign1Limits,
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
    /// Authenticate a disclosure using the provisioned issuer policy and a
    /// trusted Unix-seconds clock sampled after the channel delivers a complete
    /// candidate document and closes. The same clock sample governs MSO, IACA
    /// and certificate status; SSI sets the path time from the candidate MSO.
    /// # Errors
    /// Returns fixed output encoding failures. A clock, trust or verification
    /// failure returns the existing generated authentication-failure outcome.
    pub fn verify_provisioned_protobuf(
        self,
        request: &[u8],
        policy: ProvisionedProximityVerification<'_>,
        clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
    ) -> Result<ProtectedProtobuf, RequestError> {
        let crypto = self.crypto;
        encode_sdk_outcome(request, |request| {
            with_sdk_outcome(request, |encoded| {
                self.run(encoded, |session, reader_key, control| {
                    sdk_outcome(receive_document(
                        session,
                        ReaderRequest::Unsigned(encoded),
                        crypto,
                        control,
                        |received, control| {
                            policy.verify_received(received, crypto, reader_key, control, clock()?)
                        },
                    ))
                })
            })
        })
    }
}

impl ProvisionedProximityVerification<'_> {
    fn verify_received<P>(
        self,
        received: ReceivedDocument<'_>,
        crypto: &P,
        reader_key: &P::KeyPair,
        control: &mut dyn SessionControl,
        now: u64,
    ) -> Result<Result<SdkDocument, VerificationErrorReason>, ExchangeError>
    where
        P: P256KeyAgreementProvider
            + Sha2DigestProvider
            + HkdfSha256Provider
            + DetachedSign1Provider
            + DetachedMac0Provider<Key = Mac256Key>,
    {
        self.issuer.with_presentation(now, |scope, status, path| {
            let issuer = IssuerVerification {
                now,
                scope,
                certificate_signatures: &SsiCertificateSignatures,
                certificate_status: status,
            };
            received.verify(
                crypto,
                ExchangeVerification {
                    document: ProximityDocumentVerification {
                        issuer,
                        device_suites: self.device_suites,
                        device_limits: self.device_limits,
                    },
                    reader_key: Some(reader_key),
                },
                |signed| path.at_signing_time(signed),
                control,
                |verified| project(&verified),
            )
        })?
    }
}
