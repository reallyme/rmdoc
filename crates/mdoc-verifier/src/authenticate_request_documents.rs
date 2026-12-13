// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_authenticated_coverage::AuthenticatedAssociationData;
use crate::stage_issuer_documents::reserved;
use crate::{
    AuthenticatedCoverageErrorReason as Reason, AuthenticatedRequestDocuments,
    DeviceMacErrorReason, OpenedRequestCoverage, RequestAuthenticationPolicy, VerificationError,
    verify_ssi_device_signature, verify_ssi_encrypted_device_signature,
};
use mdoc_core::{
    DeviceAuthenticationKind, EncodedDeviceAuthentication, EncodedEncryptedDeviceAuthentication,
    EncodedProximityTranscript, MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
    encode_encrypted_device_authentication, encode_proximity_device_authentication,
};
use mdoc_crypto::{
    DetachedMac0Provider, DetachedSign1Provider, HkdfSha256Provider, Mac256Key,
    P256KeyAgreementProvider, Sha2DigestProvider,
};

/// Authenticate actual associated documents without claiming request coverage.
/// This permits incomplete field disclosure so a typed mDL age policy can examine
/// an authenticated equivalent statement. Every required document request still
/// needs an association; peer success, mandatory routes, complete source mapping,
/// exact session ownership and issuer filters are required before the one consumer.
/// A late invalid issuer, content, signature or MAC suppresses the entire result.
///
/// Use `with_authenticated_request_coverage` when exact-name/declared-alternative
/// coverage is required. Neither operation proves actual request delivery, holder
/// consent or application acceptance. This operation never upgrades field counts.
/// # Errors
/// Return fixed mapping, context, issuer, content, device or allocation reasons.
pub fn with_authenticated_request_documents<P, R>(
    coverage: &OpenedRequestCoverage<'_>,
    transcript: &EncodedProximityTranscript<'_>,
    provider: &P,
    policy: RequestAuthenticationPolicy<'_, P::KeyPair>,
    consume: impl for<'a> FnOnce(AuthenticatedRequestDocuments<'a>) -> R,
) -> Result<R, VerificationError>
where
    P: P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    let structural = coverage.coverage();
    if transcript.context().engagement().encoding_profile()
        != structural.response().encoding_profile()
        || coverage.opened_groups().iter().any(|opened| {
            opened
                .binding()
                .session()
                .is_none_or(|session| !core::ptr::eq(session, transcript))
        })
    {
        return Err(Reason::ContextMismatch.into());
    }
    crate::stage_issuer_documents::with_issuer_documents(
        coverage,
        provider,
        &policy,
        |documents, contents, indices| {
            let structural = coverage.coverage();
            let transcript_view = transcript.view()?;
            let mut payloads = reserved(documents.len())?;
            for document in documents {
                payloads.push(if document.encrypted_group().is_some() {
                    Payload::Opened(encode_encrypted_device_authentication::<
                        MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
                    >(document)?)
                } else {
                    Payload::Plain(encode_proximity_device_authentication::<
                        MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
                    >(
                        document, transcript_view.transcript()
                    )?)
                });
            }
            let mut mechanisms = reserved(documents.len())?;
            for (content, payload) in contents.iter().zip(&payloads) {
                let mechanism = content
                    .authenticated_mso()
                    .owner()
                    .issuer()
                    .input()
                    .document()
                    .device_signed()
                    .authentication()
                    .kind();
                match payload {
                    Payload::Plain(payload) => match mechanism {
                        DeviceAuthenticationKind::Signature => {
                            verify_ssi_device_signature(
                                provider,
                                content,
                                payload,
                                policy.device_suites,
                                policy.device_limits,
                            )?;
                        }
                        DeviceAuthenticationKind::Mac => {
                            crate::verify_proximity_document::verify_device_mac(
                                provider,
                                policy.reader_key,
                                content,
                                transcript,
                                payload,
                            )?
                        }
                    },
                    Payload::Opened(payload) => {
                        let opened = coverage
                            .opened_groups()
                            .iter()
                            .find(|opened| core::ptr::eq(opened.binding(), payload.binding()))
                            .ok_or(Reason::ContextMismatch)?;
                        match mechanism {
                            DeviceAuthenticationKind::Signature => {
                                verify_ssi_encrypted_device_signature(
                                    provider,
                                    opened,
                                    content,
                                    payload,
                                    policy.device_suites,
                                    policy.device_limits,
                                )?;
                            }
                            DeviceAuthenticationKind::Mac => {
                                let reader_key = policy
                                    .reader_key
                                    .ok_or(DeviceMacErrorReason::ReaderKeyMissing)?;
                                crate::verify_encrypted_device_mac::verify_payload(
                                    provider, reader_key, opened, content, payload,
                                )?;
                            }
                        }
                    }
                }
                mechanisms.push(mechanism);
            }
            let mut records = reserved(indices.len())?;
            for (association, index) in structural.associations().iter().zip(indices) {
                let content = contents.get(*index).ok_or(Reason::ContextMismatch)?;
                let issuer = crate::verify_request_issuer_filters::verify(association, content)?;
                records.push(AuthenticatedAssociationData {
                    association,
                    content,
                    mechanism: *mechanisms.get(*index).ok_or(Reason::ContextMismatch)?,
                    issuer,
                });
            }
            Ok(consume(AuthenticatedRequestDocuments {
                coverage,
                transcript,
                records: &records,
                unique_documents: documents.len(),
                evaluated_at: policy.now,
            }))
        },
    )
}

enum Payload<'a> {
    Plain(EncodedDeviceAuthentication<'a>),
    Opened(EncodedEncryptedDeviceAuthentication<'a>),
}
