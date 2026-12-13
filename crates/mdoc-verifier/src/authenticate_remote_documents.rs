// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_authenticated_coverage::AuthenticatedAssociationData;
use crate::stage_issuer_documents::{reserved, with_issuer_documents};
use crate::{
    AuthenticatedCoverageErrorReason as Reason, AuthenticatedRemoteDocuments,
    DeviceSignatureErrorReason, OpenedRequestCoverage, RemoteRequestAuthenticationPolicy,
    RequestAuthenticationPolicy, VerificationError,
};
use mdoc_core::{
    DeviceAuthenticationKind, ExpectedRemoteTranscript, MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
    encode_encrypted_device_authentication, encode_remote_device_authentication,
};
use mdoc_crypto::{DetachedSign1Provider, Sha2DigestProvider};

/// Authenticate every associated remote plain/opened credential before one consumer.
/// The caller supplies the request actually sent and every opened group. Each
/// opening must retain this same remote context owner; independently equal bytes
/// or a proximity context cannot substitute. Exact disclosure completeness remains
/// visible in structural coverage for document-type-specific acceptance policy.
///
/// # Errors
/// Returns fixed context/mapping, issuer, digest, signature, status or resource errors.
pub fn with_authenticated_remote_documents<P, R>(
    coverage: &OpenedRequestCoverage<'_>,
    transcript: &ExpectedRemoteTranscript<'_>,
    provider: &P,
    policy: RemoteRequestAuthenticationPolicy<'_>,
    consume: impl for<'a> FnOnce(AuthenticatedRemoteDocuments<'a>) -> R,
) -> Result<R, VerificationError>
where
    P: DetachedSign1Provider + Sha2DigestProvider,
{
    if transcript.encoding_profile() != coverage.coverage().response().encoding_profile()
        || coverage.opened_groups().iter().any(|opened| {
            opened
                .binding()
                .remote_session()
                .is_none_or(|actual| !core::ptr::eq(actual, transcript))
        })
    {
        return Err(Reason::ContextMismatch.into());
    }
    let issuer_policy = RequestAuthenticationPolicy::<core::convert::Infallible> {
        now: policy.now,
        certificate_signatures: policy.certificate_signatures,
        certificate_status: policy.certificate_status,
        issuers: policy.issuers,
        device_suites: policy.device_suites,
        device_limits: policy.device_limits,
        reader_key: None,
    };
    with_issuer_documents(
        coverage,
        provider,
        &issuer_policy,
        |documents, contents, indices| {
            for (document, content) in documents.iter().zip(contents) {
                if document.device_signed().authentication().kind()
                    != DeviceAuthenticationKind::Signature
                {
                    return Err(DeviceSignatureErrorReason::WrongMechanism.into());
                }
                if document.encrypted_group().is_some() {
                    let payload = encode_encrypted_device_authentication::<
                        MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
                    >(document)?;
                    let opened = coverage
                        .opened_groups()
                        .iter()
                        .find(|opened| core::ptr::eq(opened.binding(), payload.binding()))
                        .ok_or(Reason::ContextMismatch)?;
                    crate::verify_ssi_encrypted_device_signature(
                        provider,
                        opened,
                        content,
                        &payload,
                        policy.device_suites,
                        policy.device_limits,
                    )?;
                } else {
                    let payload = encode_remote_device_authentication::<
                        MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
                    >(document, transcript)?;
                    crate::verify_ssi_device_signature::verify(
                        provider,
                        content,
                        document,
                        payload.as_bytes(),
                        policy.device_suites,
                        policy.device_limits,
                    )?;
                }
            }
            let mut records = reserved(indices.len())?;
            for (association, index) in coverage.coverage().associations().iter().zip(indices) {
                let content = contents.get(*index).ok_or(Reason::ContextMismatch)?;
                let issuer = crate::verify_request_issuer_filters::verify(association, content)?;
                records.push(AuthenticatedAssociationData {
                    association,
                    content,
                    mechanism: DeviceAuthenticationKind::Signature,
                    issuer,
                });
            }
            Ok(consume(AuthenticatedRemoteDocuments {
                coverage,
                transcript,
                records: &records,
                unique_documents: documents.len(),
                evaluated_at: policy.now,
            }))
        },
    )
}
