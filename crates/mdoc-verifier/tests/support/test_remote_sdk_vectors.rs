// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{exchange, fixture, support, trust};
use codec_cbor::general::{EncodedCbor, ValueRef};
use crypto_hpke::base_p256::{P256BaseRandomError, P256BaseRng, seal_with_rng};
use mdoc_core::{
    BoundEncryptedDocuments, DocumentRequestId, DocumentRequestInfo, EncodedDeviceRequest,
    ExpectedRemoteTranscript, RemotePresentationProfile, UnverifiedDeviceResponse,
};
use mdoc_crypto::{DocumentOpenErrorReason, DocumentResponseKey, ReallyMeCrypto};
use mdoc_verifier::{
    DeviceSignatureErrorReason, VerificationErrorReason, with_verified_encrypted_document,
};
use std::{cell::Cell, fs::OpenOptions, io::Write, path::Path};
use support::{
    MAX, TestError, detached_signature, framed, policy, prepare_wire_with, with_document,
};

const MATCHED_HANDOVER: u8 = 7;
const SUBSTITUTED_HANDOVER: u8 = 8;
const MATCHED_PROOF_ENTROPY: u8 = 11;
const WRONG_PROOF_ENTROPY: u8 = 12;

// Only synthetic credentials use fixed sender entropy. Using distinct bytes
// per case avoids HPKE key and nonce reuse even in these test fixtures.
struct FixtureEntropy(u8);

impl P256BaseRng for FixtureEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), P256BaseRandomError> {
        output.fill(self.0);
        Ok(())
    }
}

fn transcript(handover: &EncodedCbor) -> Result<EncodedCbor, TestError> {
    let handover = framed(handover.as_bytes())?;
    Ok(exchange::make(&ValueRef::Array(&[
        ValueRef::Null,
        ValueRef::Null,
        ValueRef::Received(&handover),
    ]))?)
}

fn export<const N: usize>(directory: &Path, files: [(&str, &[u8]); N]) -> Result<(), TestError> {
    for (name, bytes) in files {
        // Require unused filenames so fixture regeneration cannot replace a retained vector.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(name))
            .and_then(|mut output| output.write_all(bytes))
            .map_err(|_| TestError::VectorOutput)?;
    }
    Ok(())
}

fn validate_response(
    wire: &[u8],
    request: &EncodedDeviceRequest<'_>,
    expected: &ExpectedRemoteTranscript<'_>,
    substituted: &ExpectedRemoteTranscript<'_>,
    recipient: &DocumentResponseKey,
    info: &[u8],
    accepted: bool,
) -> Result<(), TestError> {
    let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire)?;
    let binding = BoundEncryptedDocuments::bind_remote::<MAX>(request, &response, expected, 0)?;
    assert_eq!(binding.info(), info);
    let opened = recipient.open(&binding)?;
    let status = trust::Status::new(None);
    let released = Cell::new(false);
    let verified = with_verified_encrypted_document(
        &opened,
        0,
        &ReallyMeCrypto,
        policy(&status),
        trust::profiled,
        |proof| {
            released.set(true);
            proof.content().issuer_integrity().matched_item_count()
        },
    );
    if accepted {
        assert_eq!(verified?, 1);
    } else {
        assert!(matches!(
            verified.err().map(|error| error.reason()),
            Some(VerificationErrorReason::DeviceSignature(
                DeviceSignatureErrorReason::Crypto(_)
            ))
        ));
    }
    assert_eq!(released.get(), accepted);
    let wrong = BoundEncryptedDocuments::bind_remote::<MAX>(request, &response, substituted, 0)?;
    assert_eq!(
        recipient.open(&wrong).err().map(|error| error.reason()),
        Some(DocumentOpenErrorReason::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn export_remote_sdk_vectors() -> Result<(), TestError> {
    exchange::with_draft_request_for(
        fixture::TYPE,
        false,
        "age_over_21",
        1,
        |recipient, request, _, _| -> Result<(), TestError> {
            let handover = exchange::make(&ValueRef::Bytes(&[MATCHED_HANDOVER; 32]))?;
            let original = transcript(&handover)?;
            let other = transcript(&exchange::make(&ValueRef::Bytes(
                &[SUBSTITUTED_HANDOVER; 32],
            ))?)?;
            let parse = |bytes| {
                ExpectedRemoteTranscript::parse(
                    bytes,
                    RemotePresentationProfile::IsoDeviceRetrievalOutOfBand,
                    exchange::DRAFT,
                )
            };
            let expected = parse(original.as_bytes())?;
            let substituted = parse(other.as_bytes())?;
            let parameters = request
                .information()
                .and_then(|info| {
                    info.documents()
                        .iter()
                        .find(|d| d.document_id() == DocumentRequestId::new(0))
                })
                .and_then(DocumentRequestInfo::response_encryption)
                .ok_or(TestError::Missing)?;
            let parameters = framed(parameters.as_encoded())?;
            let handover = framed(handover.as_bytes())?;
            // The holder authenticates the exact alternate transcript, including the
            // parameters emitted in the request and the original handover framing.
            let info = exchange::make(&ValueRef::Array(&[
                ValueRef::Null,
                ValueRef::Received(&parameters),
                ValueRef::Received(&handover),
            ]))?;
            let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
            let make_response = |proof: &[u8], randomness, accepted| {
                let signed = detached_signature(base.response.as_bytes(), proof, 1)?;
                let (wire, _) = with_document(signed.as_bytes(), |doc| {
                    prepare_wire_with(recipient, info.as_bytes(), doc, None, |key, info, msg| {
                        seal_with_rng(key, info, msg, &mut FixtureEntropy(randomness))
                    })
                })?;
                validate_response(
                    wire.as_bytes(),
                    request,
                    &expected,
                    &substituted,
                    recipient,
                    info.as_bytes(),
                    accepted,
                )?;
                Ok::<_, TestError>(wire)
            };
            let matched = make_response(info.as_bytes(), MATCHED_PROOF_ENTROPY, true)?;
            let wrong = make_response(original.as_bytes(), WRONG_PROOF_ENTROPY, false)?;
            if let Some(directory) = std::env::var_os("RMDOC_REMOTE_VECTOR_DIR") {
                export(
                    Path::new(&directory),
                    [
                        ("request.cbor", request.as_encoded()),
                        ("transcript.cbor", original.as_bytes()),
                        ("substituted-transcript.cbor", other.as_bytes()),
                        ("response.cbor", matched.as_bytes()),
                        ("wrong-device-transcript-response.cbor", wrong.as_bytes()),
                    ],
                )?;
            }
            Ok(())
        },
    )??;
    Ok(())
}
