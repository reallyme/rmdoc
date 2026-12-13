// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real issuer authentication must precede device-key use, and the actual
//! response's encoding profile must be checked before that private operation.

#![allow(
    dead_code,
    reason = "shared synthetic fixtures support several independent test binaries"
)]

#[path = "../../mdoc-crypto/tests/support/create_encrypted_exchange.rs"]
mod exchange;
#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "support/test_mac_provider.rs"]
mod observed;
#[path = "support/create_signed_device.rs"]
mod signed;
#[path = "support/create_authenticated_exchange.rs"]
mod support;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;

use codec_cbor::general::{EncodedCbor, ValueRef};
use cose::containers::{
    AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, CryptoAgreementKeyProvider,
    OptionalKeyPolicy, PeerCurve, PeerPointEncoding,
};
use mdoc_core::{
    BoundEncryptedDocuments, EncodedProximityTranscript, ErrorReason, ReaderError,
    UnverifiedDeviceResponse, UnverifiedReaderKeyBytes, WireErrorReason,
    encode_proximity_transcript,
};
use mdoc_crypto::{P256AgreementKey, P256KeyAgreementProvider, ReallyMeCrypto};
use mdoc_verifier::{
    ProximityDocumentVerification, VerificationError, VerificationErrorReason,
    with_verified_encrypted_device_mac, with_verified_proximity_document,
};
use observed::ObservedCrypto;
use support::{MAX, TestError, detached_mac_with_headers, policy, prepare_wire, with_document};

const PREFERRED: &[u8] = b"\xa1\x01\x05";
const WIDE_FLOAT: &[u8] = &hex_literal::hex!("a201051903e8fb3ff8000000000000");
const DUPLICATE: &[u8] = b"\xa2\x01\x05\x01\x05";

fn reader_key_wire(point: &[u8]) -> Result<EncodedCbor, TestError> {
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
    Ok(exchange::make(&ValueRef::Tag(
        24,
        &ValueRef::Bytes(key.original_cose_key()),
    ))?)
}

fn check_result(
    result: Result<(), VerificationError>,
    expected: Option<WireErrorReason>,
    provider: &ObservedCrypto,
) -> Result<(), TestError> {
    if let Some(reason) = expected {
        assert_eq!(
            result.err().map(|error| error.reason()),
            Some(VerificationErrorReason::Reader(ReaderError::new(
                ErrorReason::Wire(reason)
            )))
        );
        assert_eq!(provider.agreements.get(), 0);
        assert_eq!(provider.macs.get(), 0);
    } else {
        result?;
        assert_eq!(provider.agreements.get(), 1);
        assert_eq!(provider.macs.get(), 1);
    }
    Ok(())
}

fn cases() -> [(&'static [u8], Option<WireErrorReason>); 3] {
    [
        (PREFERRED, None),
        (WIDE_FLOAT, Some(WireErrorReason::EncodingRule)),
        (DUPLICATE, Some(WireErrorReason::DuplicateKey)),
    ]
}

#[test]
fn plain_mac_profile_preflight_precedes_ecdh_and_provider_dispatch() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |_, _, original, _| -> Result<(), TestError> {
            let reader = ReallyMeCrypto.generate_key_pair(&mut exchange::FixedEntropy(9))?;
            let point = reader.public_key().as_sec1_uncompressed();
            let wire = reader_key_wire(point)?;
            let key = UnverifiedReaderKeyBytes::parse::<MAX>(wire.as_bytes(), exchange::DRAFT)?;
            let session = encode_proximity_transcript::<MAX>(original.context(), &key)?;
            verify_plain_cases(&session, &reader, point)
        },
    )?
}

fn verify_plain_cases(
    session: &EncodedProximityTranscript<'_>,
    reader: &mdoc_crypto::P256KeyPair,
    point: &[u8],
) -> Result<(), TestError> {
    let view = session.view()?;
    let raw = view.transcript().as_encoded();
    let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
    for (protected, reason) in cases() {
        let wire = detached_mac_with_headers(
            base.response.as_bytes(),
            raw,
            session.as_encoded(),
            point,
            protected,
        )?;
        with_document(wire.as_bytes(), |document| {
            let provider = ObservedCrypto::default();
            let status = trust::Status::new(None);
            let called = std::cell::Cell::new(false);
            let policy = policy(&status);
            let result = with_verified_proximity_document(
                document,
                session,
                &provider,
                ProximityDocumentVerification {
                    issuer: policy.issuer,
                    device_suites: policy.device_suites,
                    device_limits: policy.device_limits,
                },
                Some(reader),
                trust::profiled,
                |_, _| called.set(true),
            );
            check_result(result, reason, &provider)?;
            assert_eq!(called.get(), reason.is_none());
            assert_eq!(status.calls.get(), 1);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn opened_mac_profile_preflight_precedes_ecdh_and_provider_dispatch() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |recipient, request, original, info| -> Result<(), TestError> {
            let reader = ReallyMeCrypto.generate_key_pair(&mut exchange::FixedEntropy(9))?;
            let point = reader.public_key().as_sec1_uncompressed();
            let wire = reader_key_wire(point)?;
            let key = UnverifiedReaderKeyBytes::parse::<MAX>(wire.as_bytes(), exchange::DRAFT)?;
            let session = encode_proximity_transcript::<MAX>(original.context(), &key)?;
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let salt = exchange::make(&ValueRef::Tag(24, &ValueRef::Bytes(info)))?;
            for (protected, reason) in cases() {
                let doc = detached_mac_with_headers(
                    base.response.as_bytes(),
                    info,
                    salt.as_bytes(),
                    point,
                    protected,
                )?;
                let (wire, _) = with_document(doc.as_bytes(), |document| {
                    prepare_wire(recipient, info, document, None)
                })?;
                let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(
                    wire.as_bytes(),
                )?;
                let binding =
                    BoundEncryptedDocuments::bind::<MAX>(request, &response, &session, 0)?;
                let opened = recipient.open(&binding)?;
                let provider = ObservedCrypto::default();
                let status = trust::Status::new(None);
                let called = std::cell::Cell::new(false);
                let result = with_verified_encrypted_device_mac(
                    &opened,
                    0,
                    &provider,
                    &reader,
                    policy(&status).issuer,
                    trust::profiled,
                    |_| called.set(true),
                );
                check_result(result, reason, &provider)?;
                assert_eq!(called.get(), reason.is_none());
                assert_eq!(status.calls.get(), 1);
            }
            Ok(())
        },
    )?
}
