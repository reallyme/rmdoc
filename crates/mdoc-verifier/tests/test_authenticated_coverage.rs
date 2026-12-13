// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic authentication of actual plain and opened request associations.
#![allow(
    dead_code,
    reason = "shared synthetic holders support separate test binaries"
)]

#[path = "../../mdoc-crypto/tests/support/create_encrypted_exchange.rs"]
mod exchange;
#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "support/create_signed_device.rs"]
mod signed;
#[path = "support/create_authenticated_exchange.rs"]
mod support;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;

use mdoc_core::{
    BoundEncryptedDocuments, DeviceAuthenticationKind, DocumentRequestId, DocumentRequestInfo,
    DocumentRequestOptions, RequestInformation, RequestedIssuerIdentifier, ResponseDocument,
    UnverifiedDeviceResponse, encode_device_request_with_info, encode_proximity_transcript,
    match_document_disclosures,
};
use mdoc_crypto::{ReallyMeCrypto, Sign1Limits};
use mdoc_trust::{IssuerCertificateScope, IssuerTrustError, SsiCertificateSignatures};
use mdoc_verifier::{
    AuthenticatedCoverageErrorReason as Reason, IssuerFilterAssessment,
    RequestAuthenticationPolicy, RequestCoverageDisposition, RequestIssuerPolicy,
    ResponseReusePolicy, VerificationErrorReason, evaluate_opened_request_coverage,
    with_authenticated_request_coverage,
};
use ssi_trust::TrustConfig;
use std::cell::Cell;
use support::{MAX, POLICY, SUITES, TestError, detached_signature, prepare_wire, with_document};

struct Issuers(Cell<u32>);
impl RequestIssuerPolicy for Issuers {
    fn scope(&self, _: &ResponseDocument<'_>) -> Result<IssuerCertificateScope, IssuerTrustError> {
        Ok(IssuerCertificateScope::MobileDrivingLicence)
    }
    fn configuration(
        &self,
        _: &ResponseDocument<'_>,
        signed: u64,
    ) -> Result<TrustConfig, IssuerTrustError> {
        self.0.set(
            self.0
                .get()
                .checked_add(1)
                .ok_or(mdoc_trust::IssuerTrustErrorReason::ProviderContract)?,
        );
        trust::profiled(signed)
    }
}
fn policy<'a>(
    status: &'a trust::Status,
    issuers: &'a Issuers,
) -> RequestAuthenticationPolicy<
    'a,
    <ReallyMeCrypto as mdoc_crypto::P256KeyAgreementProvider>::KeyPair,
> {
    RequestAuthenticationPolicy {
        now: trust::NOW,
        certificate_signatures: &SsiCertificateSignatures,
        certificate_status: status,
        issuers,
        device_suites: SUITES,
        device_limits: Sign1Limits::default(),
        reader_key: None,
    }
}

#[test]
fn authenticates_mixed_groups_atomically_under_the_actual_transcript() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        2,
        |recipient, request, session, info| -> Result<(), TestError> {
            for suite in [
                fixture::IssuerSuite::P256,
                fixture::IssuerSuite::P384,
                fixture::IssuerSuite::P521,
            ] {
                let source = mdoc_core::UnverifiedProximityTranscript::parse::<MAX>(
                    signed::RAW,
                    mdoc_core::ProximityHandoverMethod::Qr,
                    exchange::DRAFT,
                )?;
                let base = fixture::fixture_with_issuer(
                    fixture::Mode::Common,
                    fixture::Grant::Absent,
                    None,
                    source.reader_key().unverified_key_cbor(),
                    suite,
                )?;
                let encrypted = detached_signature(base.response.as_bytes(), info, 1)?;
                let raw = session.view()?;
                let plain =
                    detached_signature(base.response.as_bytes(), raw.transcript().as_encoded(), 1)?;
                let (wire, _) = with_document(encrypted.as_bytes(), |enc| {
                    with_document(plain.as_bytes(), |plain| {
                        prepare_wire(recipient, info, enc, Some(plain))
                    })
                })?;
                let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(
                    wire.as_bytes(),
                )?;
                let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0)?;
                let opened = recipient.open(&binding)?;
                let encrypted = opened.document_at(0)?.ok_or(TestError::Missing)?;
                let plain = response.document_at(0)?.ok_or(TestError::Missing)?;
                let first =
                    match_document_disclosures(request, DocumentRequestId::new(0), &encrypted)?;
                let second =
                    match_document_disclosures(request, DocumentRequestId::new(1), &plain)?;
                let groups = [&opened];
                let matches = [&first, &second];
                let coverage = evaluate_opened_request_coverage(
                    request,
                    &response,
                    &groups,
                    &matches,
                    &[],
                    POLICY,
                )?;
                let status = trust::Status::new(None);
                let issuers = Issuers(Cell::new(0));
                let count = with_authenticated_request_coverage(
                    &coverage,
                    session,
                    &ReallyMeCrypto,
                    policy(&status, &issuers),
                    |proof| {
                        assert!(core::ptr::eq(proof.structural(), &coverage));
                        assert!(core::ptr::eq(proof.transcript(), session));
                        assert_eq!(proof.unique_document_count(), 2);
                        assert_eq!(
                            format!("{proof:?}"),
                            "AuthenticatedRequestCoverage(REDACTED)"
                        );
                        for (actual, expected) in proof.associations().zip(matches) {
                            assert!(core::ptr::eq(actual.source(), expected));
                            assert!(core::ptr::eq(actual.owner(), &proof));
                            assert_eq!(
                                actual.device_authentication(),
                                DeviceAuthenticationKind::Signature
                            );
                            assert_eq!(
                                actual.issuer_filter(),
                                IssuerFilterAssessment::NotRequested
                            );
                            assert_eq!(
                                actual
                                    .content()
                                    .authenticated_mso()
                                    .owner()
                                    .issuer()
                                    .context()
                                    .evaluated_at(),
                                trust::NOW
                            );
                            assert_eq!(
                                format!("{actual:?}"),
                                "AuthenticatedRequestAssociation(REDACTED)"
                            );
                        }
                        proof.associations().count()
                    },
                )?;
                assert_eq!(count, 2);
                assert_eq!(status.calls.get(), 2);
                assert_eq!(issuers.0.get(), 2);
                let revoked = trust::Status::new(Some(ssi_revocation::StatusCheckError::Revoked));
                let invoked = Cell::new(false);
                let failure = with_authenticated_request_coverage(
                    &coverage,
                    session,
                    &ReallyMeCrypto,
                    policy(&revoked, &issuers),
                    |_| invoked.set(true),
                )
                .err()
                .ok_or(TestError::Missing)?;
                assert!(matches!(
                    failure.reason(),
                    VerificationErrorReason::IssuerCertificateTrust(_)
                ));
                assert!(!invoked.get());
                assert_eq!(revoked.seen_time.get(), trust::NOW);
                // Equal transcript bytes in another owner cannot replace the opening's actual owner.
                let foreign =
                    encode_proximity_transcript::<MAX>(session.context(), session.reader_key())?;
                let invoked = Cell::new(false);
                let error = with_authenticated_request_coverage(
                    &coverage,
                    &foreign,
                    &ReallyMeCrypto,
                    policy(&status, &issuers),
                    |_| invoked.set(true),
                )
                .err()
                .ok_or(TestError::Missing)?;
                assert_eq!(
                    error.reason(),
                    VerificationErrorReason::AuthenticatedCoverage(Reason::ContextMismatch)
                );
                assert!(!invoked.get());
                let partial_matches = [&first];
                let partial = evaluate_opened_request_coverage(
                    request,
                    &response,
                    &groups,
                    &partial_matches,
                    &[],
                    POLICY,
                )?;
                let error = with_authenticated_request_coverage(
                    &partial,
                    session,
                    &ReallyMeCrypto,
                    policy(&status, &issuers),
                    |_| invoked.set(true),
                )
                .err()
                .ok_or(TestError::Missing)?;
                assert_eq!(
                    error.reason(),
                    VerificationErrorReason::AuthenticatedCoverage(Reason::CoverageIncomplete)
                );
                assert!(!invoked.get());
            }
            Ok(())
        },
    )?
}

#[test]
fn later_invalid_document_never_publishes_an_earlier_success() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        2,
        |recipient, request, session, info| -> Result<(), TestError> {
            for (mode, scalar) in [
                (fixture::Mode::Common, 2),
                (fixture::Mode::BadSignature, 1),
                (fixture::Mode::BadItemValue, 1),
            ] {
                let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
                let later = fixture::fixture(mode, fixture::Grant::Absent, None)?;
                let encrypted = detached_signature(base.response.as_bytes(), info, 1)?;
                let raw = session.view()?;
                let plain = detached_signature(
                    later.response.as_bytes(),
                    raw.transcript().as_encoded(),
                    scalar,
                )?;
                let (wire, _) = with_document(encrypted.as_bytes(), |enc| {
                    with_document(plain.as_bytes(), |plain| {
                        prepare_wire(recipient, info, enc, Some(plain))
                    })
                })?;
                let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(
                    wire.as_bytes(),
                )?;
                let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0)?;
                let opened = recipient.open(&binding)?;
                let encrypted = opened.document_at(0)?.ok_or(TestError::Missing)?;
                let plain = response.document_at(0)?.ok_or(TestError::Missing)?;
                let first =
                    match_document_disclosures(request, DocumentRequestId::new(0), &encrypted)?;
                let second =
                    match_document_disclosures(request, DocumentRequestId::new(1), &plain)?;
                let groups = [&opened];
                let matches = [&first, &second];
                let coverage = evaluate_opened_request_coverage(
                    request,
                    &response,
                    &groups,
                    &matches,
                    &[],
                    POLICY,
                )?;
                let status = trust::Status::new(None);
                let issuers = Issuers(Cell::new(0));
                let invoked = Cell::new(false);
                let error = with_authenticated_request_coverage(
                    &coverage,
                    session,
                    &ReallyMeCrypto,
                    policy(&status, &issuers),
                    |_| invoked.set(true),
                )
                .err()
                .ok_or(TestError::Missing)?;
                match mode {
                    fixture::Mode::Common => assert!(matches!(
                        error.reason(),
                        VerificationErrorReason::DeviceSignature(_)
                    )),
                    fixture::Mode::BadSignature => assert!(matches!(
                        error.reason(),
                        VerificationErrorReason::IssuerAuthenticationFailed
                    )),
                    fixture::Mode::BadItemValue => assert_eq!(
                        error.reason(),
                        VerificationErrorReason::IssuerAuthenticationFailed
                    ),
                    _ => return Err(TestError::Missing),
                }
                assert!(!invoked.get());
            }
            Ok(())
        },
    )?
}

#[test]
fn explicit_plain_document_reuse_authenticates_the_actual_source_once() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        2,
        |_, request, session, _| -> Result<(), TestError> {
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let raw = session.view()?;
            let plain =
                detached_signature(base.response.as_bytes(), raw.transcript().as_encoded(), 1)?;
            let response =
                UnverifiedDeviceResponse::parse::<MAX>(plain.as_bytes(), exchange::DRAFT)?;
            let document = response.document_at(0)?.ok_or(TestError::Missing)?;
            let first = match_document_disclosures(request, DocumentRequestId::new(0), &document)?;
            let second = match_document_disclosures(request, DocumentRequestId::new(1), &document)?;
            let associations = [&first, &second];
            let reuse = mdoc_verifier::RequestCoveragePolicy {
                response_reuse: ResponseReusePolicy::Allow,
                ..POLICY
            };
            let coverage = evaluate_opened_request_coverage(
                request,
                &response,
                &[],
                &associations,
                &[],
                reuse,
            )?;
            let status = trust::Status::new(None);
            let issuers = Issuers(Cell::new(0));
            with_authenticated_request_coverage(
                &coverage,
                session,
                &ReallyMeCrypto,
                policy(&status, &issuers),
                |proof| {
                    assert_eq!(proof.unique_document_count(), 1);
                    assert_eq!(proof.associations().count(), 2);
                },
            )?;
            assert_eq!(status.calls.get(), 1);
            assert_eq!(issuers.0.get(), 1);
            Ok(())
        },
    )?
}

#[test]
fn issuer_filters_match_the_actual_authenticated_signer_aki() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |_, original, session, _| -> Result<(), TestError> {
            let leaf = ssi_x509::parse_cert_der(trust::LEAF).map_err(|_| TestError::Missing)?;
            let aki = leaf
                .authority_key_identifier
                .as_ref()
                .ok_or(TestError::Missing)?;
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let raw = session.view()?;
            let plain =
                detached_signature(base.response.as_bytes(), raw.transcript().as_encoded(), 1)?;
            for (identifier, valid) in [
                (aki.as_slice(), true),
                (b"wrong-root-identifier".as_slice(), false),
            ] {
                let filters = [RequestedIssuerIdentifier::new(identifier)?];
                let docs = [DocumentRequestInfo::new(
                    original.plan(),
                    DocumentRequestId::new(0),
                    DocumentRequestOptions {
                        issuer_identifiers: Some(&filters),
                        ..DocumentRequestOptions::default()
                    },
                )?];
                let information = RequestInformation::new(original.plan(), &docs, None)?;
                let request = encode_device_request_with_info::<MAX>(&information)?;
                let response =
                    UnverifiedDeviceResponse::parse::<MAX>(plain.as_bytes(), exchange::DRAFT)?;
                let document = response.document_at(0)?.ok_or(TestError::Missing)?;
                let association =
                    match_document_disclosures(&request, DocumentRequestId::new(0), &document)?;
                let associations = [&association];
                let coverage = evaluate_opened_request_coverage(
                    &request,
                    &response,
                    &[],
                    &associations,
                    &[],
                    POLICY,
                )?;
                assert_eq!(
                    coverage.coverage().disposition(),
                    RequestCoverageDisposition::PendingIssuerFilters
                );
                let status = trust::Status::new(None);
                let issuers = Issuers(Cell::new(0));
                let invoked = Cell::new(false);
                let result =
                    with_authenticated_request_coverage(
                        &coverage,
                        session,
                        &ReallyMeCrypto,
                        policy(&status, &issuers),
                        |proof| {
                            invoked.set(true);
                            assert!(
                                proof.associations().all(|proof| proof.issuer_filter()
                                    == IssuerFilterAssessment::Matched)
                            );
                        },
                    );
                if valid {
                    result?;
                    assert!(invoked.get());
                } else {
                    assert_eq!(
                        result.err().map(|error| error.reason()),
                        Some(VerificationErrorReason::AuthenticatedCoverage(
                            Reason::IssuerIdentifierRejected
                        ))
                    );
                    assert!(!invoked.get());
                }
            }
            Ok(())
        },
    )?
}

#[test]
fn mixed_macs_require_the_live_reader_and_the_distinct_transcript_salts() -> Result<(), TestError> {
    use codec_cbor::general::ValueRef;
    use cose::containers::{
        AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, CryptoAgreementKeyProvider,
        OptionalKeyPolicy, PeerCurve, PeerPointEncoding,
    };
    use mdoc_core::UnverifiedReaderKeyBytes;
    use mdoc_crypto::{P256AgreementKey, P256KeyAgreementProvider};
    use mdoc_verifier::DeviceMacErrorReason;
    use support::detached_mac;

    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        2,
        |recipient, request, session, info| -> Result<(), TestError> {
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
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let salt = exchange::make(&ValueRef::Tag(24, &ValueRef::Bytes(info)))?;
            let enc = detached_mac(base.response.as_bytes(), info, salt.as_bytes(), point)?;
            let raw = session.view()?;
            let plain = detached_mac(
                base.response.as_bytes(),
                raw.transcript().as_encoded(),
                session.as_encoded(),
                point,
            )?;
            let (wire, _) = with_document(enc.as_bytes(), |enc| {
                with_document(plain.as_bytes(), |plain| {
                    prepare_wire(recipient, info, enc, Some(plain))
                })
            })?;
            let response =
                UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
            let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, &session, 0)?;
            let opened = recipient.open(&binding)?;
            let enc = opened.document_at(0)?.ok_or(TestError::Missing)?;
            let plain = response.document_at(0)?.ok_or(TestError::Missing)?;
            let first = match_document_disclosures(request, DocumentRequestId::new(0), &enc)?;
            let second = match_document_disclosures(request, DocumentRequestId::new(1), &plain)?;
            let groups = [&opened];
            let matches = [&first, &second];
            let coverage = evaluate_opened_request_coverage(
                request,
                &response,
                &groups,
                &matches,
                &[],
                POLICY,
            )?;
            let status = trust::Status::new(None);
            let issuers = Issuers(Cell::new(0));
            for (key, expected) in [
                (None, Some(DeviceMacErrorReason::ReaderKeyMissing)),
                (Some(&other), Some(DeviceMacErrorReason::ReaderKeyMismatch)),
                (Some(&reader), None),
            ] {
                let mut policy = policy(&status, &issuers);
                policy.reader_key = key;
                let invoked = Cell::new(false);
                let result = with_authenticated_request_coverage(
                    &coverage,
                    &session,
                    &ReallyMeCrypto,
                    policy,
                    |proof| {
                        invoked.set(true);
                        assert!(
                            proof
                                .associations()
                                .all(|actual| actual.device_authentication()
                                    == DeviceAuthenticationKind::Mac)
                        );
                    },
                );
                if let Some(expected) = expected {
                    assert_eq!(
                        result.err().map(|error| error.reason()),
                        Some(VerificationErrorReason::DeviceMac(expected))
                    );
                    assert!(!invoked.get());
                } else {
                    result?;
                    assert!(invoked.get());
                }
            }
            Ok(())
        },
    )?
}

#[test]
fn reused_document_must_satisfy_every_original_issuer_filter() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        2,
        |_, original, session, _| -> Result<(), TestError> {
            let leaf = ssi_x509::parse_cert_der(trust::LEAF).map_err(|_| TestError::Missing)?;
            let aki = leaf
                .authority_key_identifier
                .as_ref()
                .ok_or(TestError::Missing)?;
            let good = [RequestedIssuerIdentifier::new(aki)?];
            let bad = [RequestedIssuerIdentifier::new(b"different-issuer")?];
            let docs = [
                DocumentRequestInfo::new(
                    original.plan(),
                    DocumentRequestId::new(0),
                    DocumentRequestOptions {
                        issuer_identifiers: Some(&good),
                        ..DocumentRequestOptions::default()
                    },
                )?,
                DocumentRequestInfo::new(
                    original.plan(),
                    DocumentRequestId::new(1),
                    DocumentRequestOptions {
                        issuer_identifiers: Some(&bad),
                        ..DocumentRequestOptions::default()
                    },
                )?,
            ];
            let information = RequestInformation::new(original.plan(), &docs, None)?;
            let request = encode_device_request_with_info::<MAX>(&information)?;
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let raw = session.view()?;
            let plain =
                detached_signature(base.response.as_bytes(), raw.transcript().as_encoded(), 1)?;
            let response =
                UnverifiedDeviceResponse::parse::<MAX>(plain.as_bytes(), exchange::DRAFT)?;
            let document = response.document_at(0)?.ok_or(TestError::Missing)?;
            let first = match_document_disclosures(&request, DocumentRequestId::new(0), &document)?;
            let second =
                match_document_disclosures(&request, DocumentRequestId::new(1), &document)?;
            let associations = [&first, &second];
            let reuse = mdoc_verifier::RequestCoveragePolicy {
                response_reuse: ResponseReusePolicy::Allow,
                ..POLICY
            };
            let coverage = evaluate_opened_request_coverage(
                &request,
                &response,
                &[],
                &associations,
                &[],
                reuse,
            )?;
            let status = trust::Status::new(None);
            let issuers = Issuers(Cell::new(0));
            let invoked = Cell::new(false);
            let error = with_authenticated_request_coverage(
                &coverage,
                session,
                &ReallyMeCrypto,
                policy(&status, &issuers),
                |_| invoked.set(true),
            )
            .err()
            .ok_or(TestError::Missing)?;
            assert_eq!(
                error.reason(),
                VerificationErrorReason::AuthenticatedCoverage(Reason::IssuerIdentifierRejected)
            );
            assert!(!invoked.get());
            assert_eq!(status.calls.get(), 1);
            assert_eq!(issuers.0.get(), 1);
            Ok(())
        },
    )?
}
