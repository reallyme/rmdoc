// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Exact remote document-encryption binding and atomic issuer/device verification.

#![cfg(feature = "native")]
#![allow(
    dead_code,
    reason = "synthetic fixtures shared with other verification test binaries"
)]
#[path = "../../mdoc-crypto/tests/support/create_encrypted_exchange.rs"]
mod exchange;
#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "support/test_remote_sdk_vectors.rs"]
mod remote_sdk_vectors;
#[path = "support/create_signed_device.rs"]
mod signed;
#[path = "support/create_authenticated_exchange.rs"]
mod support;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    BoundEncryptedDocuments, ExpectedRemoteTranscript, IsoEncodingProfile,
    RemotePresentationProfile, UnverifiedDeviceResponse,
};
use mdoc_crypto::{DocumentOpenErrorReason, ReallyMeCrypto, Sign1Evidence, Sign1Suite};
use mdoc_verifier::with_verified_encrypted_document;
use support::{MAX, TestError, detached_signature, framed, policy, prepare_wire, with_document};

#[test]
fn remote_draft_groups_authenticate_exact_alternate_transcript_and_issuer_path()
-> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |recipient, request, _, _| -> Result<(), TestError> {
            let handover = exchange::make(&ValueRef::Bytes(&[7; 32]))?;
            let handover_frame = framed(handover.as_bytes())?;
            let original = exchange::make(&ValueRef::Array(&[
                ValueRef::Null,
                ValueRef::Null,
                ValueRef::Received(&handover_frame),
            ]))?;
            let expected = ExpectedRemoteTranscript::parse(
                original.as_bytes(),
                RemotePresentationProfile::IsoDeviceRetrievalOutOfBand,
                exchange::DRAFT,
            )?;
            let parameters = request
                .information()
                .and_then(|i| {
                    i.documents()
                        .iter()
                        .find(|d| d.document_id() == mdoc_core::DocumentRequestId::new(0))
                })
                .and_then(mdoc_core::DocumentRequestInfo::response_encryption)
                .ok_or(TestError::Missing)?;
            let parameters = framed(parameters.as_encoded())?;
            // Independent holder construction uses the exact emitted parameter wrapper.
            let info = exchange::make(&ValueRef::Array(&[
                ValueRef::Null,
                ValueRef::Received(&parameters),
                ValueRef::Received(&handover_frame),
            ]))?;
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let signed = detached_signature(base.response.as_bytes(), info.as_bytes(), 1)?;
            let (wire, _) = with_document(signed.as_bytes(), |document| {
                prepare_wire(recipient, info.as_bytes(), document, None)
            })?;
            let response =
                UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
            let binding =
                BoundEncryptedDocuments::bind_remote::<MAX>(request, &response, &expected, 0)?;
            assert_eq!(binding.info(), info.as_bytes());
            assert!(binding.session().is_none());
            assert!(
                binding
                    .remote_session()
                    .is_some_and(|actual| core::ptr::eq(actual, &expected))
            );
            let opened = recipient.open(&binding)?;
            let status = trust::Status::new(None);
            let suite = with_verified_encrypted_document(
                &opened,
                0,
                &ReallyMeCrypto,
                policy(&status),
                trust::profiled,
                |proof| {
                    assert!(core::ptr::eq(proof.opened(), &opened));
                    assert_eq!(
                        proof.payload().as_encoded(),
                        proof.signature().detached_payload()
                    );
                    proof.signature().suite()
                },
            )?;
            assert_eq!(suite, Sign1Suite::Es256P256);
            assert_eq!(status.calls.get(), 1);
            let duplicate = ExpectedRemoteTranscript::parse(
                original.as_bytes(),
                RemotePresentationProfile::IsoDeviceRetrievalOutOfBand,
                exchange::DRAFT,
            )?;
            let second =
                BoundEncryptedDocuments::bind_remote::<MAX>(request, &response, &duplicate, 0)?;
            assert!(!binding.same_session(&second));
            assert!(binding.same_session(&binding));
            Ok(())
        },
    )??;
    Ok(())
}

#[test]
fn remote_ciphertext_and_device_proof_both_bind_to_the_alternate_transcript()
-> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |recipient, request, _, _| -> Result<(), TestError> {
            let handover = exchange::make(&ValueRef::Bytes(&[7; 32]))?;
            let handover_frame = framed(handover.as_bytes())?;
            let original = exchange::make(&ValueRef::Array(&[
                ValueRef::Null,
                ValueRef::Null,
                ValueRef::Received(&handover_frame),
            ]))?;
            let expected = ExpectedRemoteTranscript::parse(
                original.as_bytes(),
                RemotePresentationProfile::IsoDeviceRetrievalOutOfBand,
                exchange::DRAFT,
            )?;
            let parameters = request
                .information()
                .and_then(|i| {
                    i.documents()
                        .iter()
                        .find(|d| d.document_id() == mdoc_core::DocumentRequestId::new(0))
                })
                .and_then(mdoc_core::DocumentRequestInfo::response_encryption)
                .ok_or(TestError::Missing)?;
            let parameters = framed(parameters.as_encoded())?;
            let info = exchange::make(&ValueRef::Array(&[
                ValueRef::Null,
                ValueRef::Received(&parameters),
                ValueRef::Received(&handover_frame),
            ]))?;
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            for (proof_transcript, sealing_transcript, opens, verifies) in [
                (info.as_bytes(), original.as_bytes(), false, false),
                (original.as_bytes(), info.as_bytes(), true, false),
                (info.as_bytes(), info.as_bytes(), true, true),
            ] {
                let signed = detached_signature(base.response.as_bytes(), proof_transcript, 1)?;
                let (wire, _) = with_document(signed.as_bytes(), |document| {
                    prepare_wire(recipient, sealing_transcript, document, None)
                })?;
                let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(
                    wire.as_bytes(),
                )?;
                let binding =
                    BoundEncryptedDocuments::bind_remote::<MAX>(request, &response, &expected, 0)?;
                match recipient.open(&binding) {
                    Ok(opened) => {
                        assert!(opens);
                        let status = trust::Status::new(None);
                        assert_eq!(
                            with_verified_encrypted_document(
                                &opened,
                                0,
                                &ReallyMeCrypto,
                                policy(&status),
                                trust::profiled,
                                |_| ()
                            )
                            .is_ok(),
                            verifies
                        );
                    }
                    Err(error) => {
                        assert!(!opens);
                        assert_eq!(
                            error.reason(),
                            DocumentOpenErrorReason::AuthenticationFailed
                        );
                    }
                }
            }
            Ok(())
        },
    )??;
    Ok(())
}

#[test]
fn baseline_openid_and_2021_contexts_cannot_enable_draft_group_decryption() -> Result<(), TestError>
{
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |recipient, request, _, info| -> Result<(), TestError> {
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let (wire, _) = with_document(base.response.as_bytes(), |document| {
                prepare_wire(recipient, info, document, None)
            })?;
            let response =
                UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
            let label = exchange::make(&ValueRef::Array(&[
                ValueRef::Text("OpenID4VPHandover"),
                ValueRef::Bytes(&[7; 32]),
            ]))?;
            let label_frame = framed(label.as_bytes())?;
            let final_transcript = exchange::make(&ValueRef::Array(&[
                ValueRef::Null,
                ValueRef::Null,
                ValueRef::Received(&label_frame),
            ]))?;
            let baseline = ExpectedRemoteTranscript::parse(
                final_transcript.as_bytes(),
                RemotePresentationProfile::OpenId4VpRedirect,
                exchange::DRAFT,
            )?;
            assert_eq!(
                BoundEncryptedDocuments::bind_remote::<MAX>(request, &response, &baseline, 0)
                    .err()
                    .map(|error| error.reason()),
                Some(mdoc_core::ErrorReason::SessionSetup(
                    mdoc_core::SessionSetupErrorReason::RemoteTranscriptShape
                ))
            );
            let legacy = ExpectedRemoteTranscript::parse(
                final_transcript.as_bytes(),
                RemotePresentationProfile::IsoDeviceRetrievalOutOfBand,
                IsoEncodingProfile::Iso2021,
            )?;
            assert_eq!(
                BoundEncryptedDocuments::bind_remote::<MAX>(request, &response, &legacy, 0)
                    .err()
                    .map(|error| error.reason()),
                Some(mdoc_core::ErrorReason::DocumentEncryption(
                    mdoc_core::DocumentEncryptionErrorReason::DraftProfileRequired
                ))
            );
            // An absent group cannot borrow a request's encryption offer.
            let fields = [
                MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
                MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
            ];
            let no_groups = exchange::make(&ValueRef::Map(&fields))?;
            let absent = UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(
                no_groups.as_bytes(),
            )?;
            let external = ExpectedRemoteTranscript::parse(
                final_transcript.as_bytes(),
                RemotePresentationProfile::IsoDeviceRetrievalOutOfBand,
                exchange::DRAFT,
            )?;
            assert_eq!(
                BoundEncryptedDocuments::bind_remote::<MAX>(request, &absent, &external, 0)
                    .err()
                    .map(|error| error.reason()),
                Some(mdoc_core::ErrorReason::DocumentEncryption(
                    mdoc_core::DocumentEncryptionErrorReason::UnrequestedGroup
                ))
            );
            Ok(())
        },
    )??;
    Ok(())
}

struct Issuers;
impl mdoc_verifier::RequestIssuerPolicy for Issuers {
    fn scope(
        &self,
        _: &mdoc_core::ResponseDocument<'_>,
    ) -> Result<mdoc_trust::IssuerCertificateScope, mdoc_trust::IssuerTrustError> {
        Ok(mdoc_trust::IssuerCertificateScope::MobileDrivingLicence)
    }
    fn configuration(
        &self,
        _: &mdoc_core::ResponseDocument<'_>,
        signed: u64,
    ) -> Result<ssi_trust::TrustConfig, mdoc_trust::IssuerTrustError> {
        trust::profiled(signed)
    }
}
#[test]
fn mixed_remote_credentials_are_authenticated_atomically_before_the_consumer()
-> Result<(), TestError> {
    use mdoc_core::{DocumentRequestId, match_document_disclosures};
    use mdoc_verifier::{
        RemoteRequestAuthenticationPolicy, evaluate_opened_request_coverage,
        with_authenticated_remote_documents,
    };
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        2,
        |recipient, request, _, _| -> Result<(), TestError> {
            let handover = exchange::make(&ValueRef::Bytes(&[9; 32]))?;
            let handover_frame = framed(handover.as_bytes())?;
            let original = exchange::make(&ValueRef::Array(&[
                ValueRef::Null,
                ValueRef::Null,
                ValueRef::Received(&handover_frame),
            ]))?;
            let expected = ExpectedRemoteTranscript::parse(
                original.as_bytes(),
                RemotePresentationProfile::IsoDeviceRetrievalOutOfBand,
                exchange::DRAFT,
            )?;
            let parameters = request
                .information()
                .and_then(|i| {
                    i.documents()
                        .iter()
                        .find(|d| d.document_id() == DocumentRequestId::new(0))
                })
                .and_then(mdoc_core::DocumentRequestInfo::response_encryption)
                .ok_or(TestError::Missing)?;
            let parameters = framed(parameters.as_encoded())?;
            let info = exchange::make(&ValueRef::Array(&[
                ValueRef::Null,
                ValueRef::Received(&parameters),
                ValueRef::Received(&handover_frame),
            ]))?;
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let encrypted = detached_signature(base.response.as_bytes(), info.as_bytes(), 1)?;
            for scalar in [1, 3] {
                let plain =
                    detached_signature(base.response.as_bytes(), original.as_bytes(), scalar)?;
                with_document(encrypted.as_bytes(), |encrypted| {
                    with_document(plain.as_bytes(), |plain| {
                        let (wire, _) =
                            prepare_wire(recipient, info.as_bytes(), encrypted, Some(plain))?;
                        let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<
                            MAX,
                        >(wire.as_bytes())?;
                        let bound = BoundEncryptedDocuments::bind_remote::<MAX>(
                            request, &response, &expected, 0,
                        )?;
                        let opened = recipient.open(&bound)?;
                        let encrypted = opened.document_at(0)?.ok_or(TestError::Missing)?;
                        let plain = response.document_at(0)?.ok_or(TestError::Missing)?;
                        let first = match_document_disclosures(
                            request,
                            DocumentRequestId::new(0),
                            &encrypted,
                        )?;
                        let second =
                            match_document_disclosures(request, DocumentRequestId::new(1), &plain)?;
                        let groups = [&opened];
                        let associations = [&first, &second];
                        let coverage = evaluate_opened_request_coverage(
                            request,
                            &response,
                            &groups,
                            &associations,
                            &[],
                            support::POLICY,
                        )?;
                        let status = trust::Status::new(None);
                        let called = std::cell::Cell::new(false);
                        let result = with_authenticated_remote_documents(
                            &coverage,
                            &expected,
                            &ReallyMeCrypto,
                            RemoteRequestAuthenticationPolicy {
                                now: trust::NOW,
                                certificate_signatures: &mdoc_trust::SsiCertificateSignatures,
                                certificate_status: &status,
                                issuers: &Issuers,
                                device_suites: support::SUITES,
                                device_limits: mdoc_crypto::Sign1Limits::default(),
                            },
                            |proof| {
                                called.set(true);
                                assert_eq!(proof.unique_document_count(), 2);
                                assert_eq!(proof.associations().count(), 2);
                                assert!(core::ptr::eq(proof.transcript(), &expected));
                                assert_eq!(
                                    proof
                                        .associations()
                                        .filter(|a| a
                                            .source()
                                            .document()
                                            .encrypted_group()
                                            .is_some())
                                        .count(),
                                    1
                                );
                            },
                        );
                        assert_eq!(result.is_ok(), scalar == 1);
                        assert_eq!(called.get(), scalar == 1);
                        Ok(())
                    })
                })?;
            }
            Ok(())
        },
    )??;
    Ok(())
}
