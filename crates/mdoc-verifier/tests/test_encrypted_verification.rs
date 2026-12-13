// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Synthetic issuer and device verification across HPKE and mixed disclosure groups.

#![allow(
    dead_code,
    reason = "shared synthetic fixtures are also used by other test binaries"
)]

#[path = "../../mdoc-crypto/tests/support/create_encrypted_exchange.rs"]
mod exchange;
#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "support/create_signed_device.rs"]
mod signed;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;

use codec_cbor::general::ValueRef;
use cose::containers::{
    AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, CryptoAgreementKeyProvider,
    OptionalKeyPolicy, PeerCurve, PeerPointEncoding,
};
use mdoc_core::{
    BoundEncryptedDocuments, DisclosureMatchErrorReason, DocumentRequestId, ErrorReason,
    UnverifiedDeviceResponse, UnverifiedEncryptedPlaintext, UnverifiedReaderKeyBytes,
    encode_proximity_transcript, match_document_disclosures,
};
use mdoc_crypto::{
    Mac0Evidence, MacAlgorithm, P256AgreementKey, P256KeyAgreementProvider, ReallyMeCrypto,
    Sign1Evidence, Sign1Limits, Sign1Suite,
};
use mdoc_verifier::{
    DeviceMacErrorReason, ProximityDocumentVerification, RequestCoverageDisposition,
    RequestCoverageErrorReason, VerificationErrorReason, evaluate_opened_request_coverage,
    with_verified_encrypted_device_mac, with_verified_encrypted_document,
    with_verified_proximity_document,
};

#[path = "support/create_authenticated_exchange.rs"]
mod support;
use support::{
    MAX, POLICY, TestError, detached_mac, detached_signature, policy, prepare_wire, with_document,
};

#[test]
fn verifies_opened_issuer_and_device_and_counts_mixed_disclosures() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        2,
        |recipient, request, session, info| -> Result<(), TestError> {
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let signed = detached_signature(base.response.as_bytes(), info, 1)?;
            let (wire, original) = with_document(signed.as_bytes(), |encrypted| {
                with_document(base.response.as_bytes(), |plain| {
                    prepare_wire(recipient, info, encrypted, Some(plain))
                })
            })?;
            let response =
                UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
            let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0)?;
            let opened = recipient.open(&binding)?;
            let status = trust::Status::new(None);
            let scheme = with_verified_encrypted_document(
                &opened,
                0,
                &ReallyMeCrypto,
                policy(&status),
                trust::profiled,
                |proof| {
                    assert!(core::ptr::eq(proof.opened(), &opened));
                    assert!(core::ptr::eq(proof.payload().binding(), &binding));
                    assert_eq!(
                        proof.signature().detached_payload(),
                        proof.payload().as_encoded()
                    );
                    proof.signature().suite()
                },
            )?;
            assert_eq!(scheme, Sign1Suite::Es256P256);
            assert_eq!(status.calls.get(), 1);

            let encrypted = opened.document_at(0)?.ok_or(TestError::Missing)?;
            let plain = response.document_at(0)?.ok_or(TestError::Missing)?;
            let first = match_document_disclosures(request, DocumentRequestId::new(0), &encrypted)?;
            let second = match_document_disclosures(request, DocumentRequestId::new(1), &plain)?;
            let opened_groups = [&opened];
            let associations = [&first, &second];
            let result = evaluate_opened_request_coverage(
                request,
                &response,
                &opened_groups,
                &associations,
                &[],
                POLICY,
            )?;
            assert_eq!(
                result.coverage().disposition(),
                RequestCoverageDisposition::Covered
            );
            assert_eq!(result.coverage().unassigned_document_count(), 0);

            let partial = evaluate_opened_request_coverage(
                request,
                &response,
                &opened_groups,
                &[&second],
                &[],
                POLICY,
            )?
            .coverage()
            .disposition();
            assert_eq!(partial, RequestCoverageDisposition::MappingIncomplete);
            assert_eq!(
                evaluate_opened_request_coverage(request, &response, &[], &[&second], &[], POLICY)
                    .err()
                    .map(|e| e.reason()),
                Some(VerificationErrorReason::RequestCoverage(
                    RequestCoverageErrorReason::EncryptedGroupsIncomplete
                ))
            );
            assert_eq!(
                match_document_disclosures(request, DocumentRequestId::new(1), &encrypted)
                    .err()
                    .map(|e| e.reason()),
                Some(ErrorReason::DisclosureMatch(
                    DisclosureMatchErrorReason::EncryptedRequestMismatch
                ))
            );
            let copied = UnverifiedEncryptedPlaintext::parse(original.as_bytes(), fixture::TYPE)?;
            let copied_doc = copied.document_at(&binding, 0)?.ok_or(TestError::Missing)?;
            let copied_match =
                match_document_disclosures(request, DocumentRequestId::new(0), &copied_doc)?;
            assert!(!opened.contains_document(&copied_doc)?);
            assert_eq!(
                evaluate_opened_request_coverage(
                    request,
                    &response,
                    &opened_groups,
                    &[&copied_match, &second],
                    &[],
                    POLICY
                )
                .err()
                .map(|e| e.reason()),
                Some(VerificationErrorReason::RequestCoverage(
                    RequestCoverageErrorReason::ContextMismatch
                ))
            );
            Ok(())
        },
    )?
}

#[test]
fn ciphertext_with_wrong_signature_or_issuer_does_not_authenticate() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |recipient, request, session, info| -> Result<(), TestError> {
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let wrong_issuer =
                fixture::fixture(fixture::Mode::BadSignature, fixture::Grant::Absent, None)?;
            for (bytes, context, scalar, device_failure) in [
                (base.response.as_bytes(), signed::RAW, 1, true),
                (base.response.as_bytes(), info, 2, true),
                (wrong_issuer.response.as_bytes(), info, 1, false),
            ] {
                let document = detached_signature(bytes, context, scalar)?;
                let (wire, _) = with_document(document.as_bytes(), |encrypted| {
                    prepare_wire(recipient, info, encrypted, None)
                })?;
                let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(
                    wire.as_bytes(),
                )?;
                let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0)?;
                let opened = recipient.open(&binding)?;
                let status = trust::Status::new(None);
                let failure = with_verified_encrypted_document(
                    &opened,
                    0,
                    &ReallyMeCrypto,
                    policy(&status),
                    trust::profiled,
                    |_| (),
                )
                .err()
                .ok_or(TestError::Missing)?;
                assert_eq!(
                    matches!(
                        failure.reason(),
                        VerificationErrorReason::DeviceSignature(_)
                    ),
                    device_failure
                );
            }
            Ok(())
        },
    )?
}

#[test]
fn opened_device_mac_binds_actual_reader_key_and_tagged_alternate_salt() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |recipient, request, session, info| -> Result<(), TestError> {
            let reader = ReallyMeCrypto.generate_key_pair(&mut exchange::FixedEntropy(9))?;
            let other = ReallyMeCrypto.generate_key_pair(&mut exchange::FixedEntropy(8))?;
            let point = reader.public_key().as_sec1_uncompressed();
            let advertised = AgreementKey::from_public_key(
                PeerCurve::P256,
                point,
                PeerPointEncoding::Ec2Coordinates,
                AgreementKeyPolicy {
                    allowed_curves: &[PeerCurve::P256],
                    optional_parameters: OptionalKeyPolicy::IsoPeer,
                    ec2_encoding: AgreementEc2EncodingPolicy::FullCoordinatesOnly,
                },
                &CryptoAgreementKeyProvider,
            )?;
            let advertised = exchange::make(&ValueRef::Tag(
                24,
                &ValueRef::Bytes(advertised.original_cose_key()),
            ))?;
            let reader_wire =
                UnverifiedReaderKeyBytes::parse::<MAX>(advertised.as_bytes(), exchange::DRAFT)?;
            let session = encode_proximity_transcript::<MAX>(session.context(), &reader_wire)?;
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let expected_salt = exchange::make(&ValueRef::Tag(24, &ValueRef::Bytes(info)))?;
            for (salt, valid) in [
                (expected_salt.as_bytes(), true),
                (session.as_encoded(), false),
                (info, false),
            ] {
                let document = detached_mac(base.response.as_bytes(), info, salt, point)?;
                let (wire, _) = with_document(document.as_bytes(), |encrypted| {
                    prepare_wire(recipient, info, encrypted, None)
                })?;
                let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(
                    wire.as_bytes(),
                )?;
                let binding =
                    BoundEncryptedDocuments::bind::<MAX>(request, &response, &session, 0)?;
                assert_eq!(binding.info(), info);
                let opened = recipient.open(&binding)?;
                let status = trust::Status::new(None);
                let rejected = with_verified_encrypted_device_mac(
                    &opened,
                    0,
                    &ReallyMeCrypto,
                    &other,
                    policy(&status).issuer,
                    trust::profiled,
                    |_| (),
                );
                assert_eq!(
                    rejected.err().map(|e| e.reason()),
                    Some(VerificationErrorReason::DeviceMac(
                        DeviceMacErrorReason::ReaderKeyMismatch
                    ))
                );
                let verified = with_verified_encrypted_device_mac(
                    &opened,
                    0,
                    &ReallyMeCrypto,
                    &reader,
                    policy(&status).issuer,
                    trust::profiled,
                    |proof| {
                        assert!(core::ptr::eq(proof.opened(), &opened));
                        assert_eq!(proof.mac().detached_payload(), proof.payload().as_encoded());
                        proof.mac().algorithm()
                    },
                );
                if valid {
                    assert_eq!(verified?, MacAlgorithm::Hmac256_256);
                } else {
                    let failure = verified.err().ok_or(TestError::Missing)?;
                    assert!(matches!(
                        failure.reason(),
                        VerificationErrorReason::DeviceMac(DeviceMacErrorReason::Crypto(_))
                    ));
                }
            }
            Ok(())
        },
    )?
}

#[test]
fn plain_device_mac_binds_the_original_tagged_session_and_live_reader_key() -> Result<(), TestError>
{
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |_, _, session, _| -> Result<(), TestError> {
            let reader = ReallyMeCrypto.generate_key_pair(&mut exchange::FixedEntropy(9))?;
            let other = ReallyMeCrypto.generate_key_pair(&mut exchange::FixedEntropy(8))?;
            let point = reader.public_key().as_sec1_uncompressed();
            let key = AgreementKey::from_public_key(
                PeerCurve::P256,
                point,
                PeerPointEncoding::Ec2Coordinates,
                AgreementKeyPolicy {
                    allowed_curves: &[PeerCurve::P256],
                    optional_parameters: OptionalKeyPolicy::IsoPeer,
                    ec2_encoding: AgreementEc2EncodingPolicy::FullCoordinatesOnly,
                },
                &CryptoAgreementKeyProvider,
            )?;
            let wire = exchange::make(&ValueRef::Tag(
                24,
                &ValueRef::Bytes(key.original_cose_key()),
            ))?;
            let key = UnverifiedReaderKeyBytes::parse::<MAX>(wire.as_bytes(), exchange::DRAFT)?;
            let session = encode_proximity_transcript::<MAX>(session.context(), &key)?;
            let view = session.view()?;
            let raw = view.transcript().as_encoded();
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            for (salt, valid) in [(session.as_encoded(), true), (raw, false)] {
                let document = detached_mac(base.response.as_bytes(), raw, salt, point)?;
                with_document(document.as_bytes(), |document| {
                    let status = trust::Status::new(None);
                    let verify = |key| {
                        with_verified_proximity_document(
                            document,
                            &session,
                            &ReallyMeCrypto,
                            ProximityDocumentVerification {
                                issuer: policy(&status).issuer,
                                device_suites: &[Sign1Suite::Es256P256],
                                device_limits: Sign1Limits::default(),
                            },
                            key,
                            trust::profiled,
                            |_, mechanism| mechanism,
                        )
                    };
                    let wrong = verify(Some(&other));
                    assert_eq!(
                        wrong.err().map(|failure| failure.reason()),
                        Some(VerificationErrorReason::DeviceMac(
                            DeviceMacErrorReason::ReaderKeyMismatch
                        ))
                    );
                    let absent = verify(None);
                    assert_eq!(
                        absent.err().map(|failure| failure.reason()),
                        Some(VerificationErrorReason::DeviceMac(
                            DeviceMacErrorReason::ReaderKeyMissing
                        ))
                    );
                    let result = verify(Some(&reader));
                    if valid {
                        assert_eq!(result?, mdoc_core::DeviceAuthenticationKind::Mac);
                    } else {
                        assert!(matches!(
                            result.err().map(|failure| failure.reason()),
                            Some(VerificationErrorReason::DeviceMac(
                                DeviceMacErrorReason::Crypto(_)
                            ))
                        ));
                    }
                    Ok(())
                })?;
            }
            Ok(())
        },
    )?
}
