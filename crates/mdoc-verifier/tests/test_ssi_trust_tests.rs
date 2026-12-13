// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SSI certificate path/status and real issuerAuth composition, without holder proof.
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;
#[path = "support/create_ssi_input.rs"]
mod wire;

use mdoc_core::{
    IsoEncodingProfile, ProximityHandoverMethod, UnverifiedDeviceResponse,
    UnverifiedProximityTranscript,
};
use mdoc_trust::{IssuerCertificateScope, IssuerTrustErrorReason, SsiCertificateSignatures};
use mdoc_verifier::{
    VerificationErrorReason, authenticate_ssi_issuer_with_trust, prepare_ssi_issuer_input,
};
use ssi_mdoc::{
    CoseX5ChainIssuerAuthSigner, MdocElement, MdocIssueConfig, ValidityInfo,
    encode_mdoc_issuer_signed_cbor,
};
use ssi_revocation::StatusCheckError;
use thiserror::Error;

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic wire fixture failed")]
    Wire(#[from] wire::TestError),
    #[error("synthetic shared issuance failed")]
    Shared(#[from] ssi_mdoc::MdocEnvelopeError),
    #[error("synthetic reader operation failed")]
    Reader(#[from] mdoc_core::ReaderError),
    #[error("synthetic authentication failed")]
    Verification(#[from] mdoc_verifier::VerificationError),
    #[error("synthetic fixture invalid")]
    Fixture,
}
struct FixtureRandom;
impl crypto_csprng::SecureRandom for FixtureRandom {
    fn fill_secure(
        &mut self,
        output: &mut [u8],
        _kind: crypto_core::RngOutputKind,
    ) -> Result<(), crypto_core::CryptoError> {
        // Test-only deterministic issuance gives this single item digestID 0.
        // The fixed randomizer is synthetic and establishes no entropy assurance.
        output.fill(0);
        Ok(())
    }
}
fn response(
    doc_type: &str,
    tamper: bool,
    signed: u64,
    until: u64,
) -> Result<codec_cbor::general::EncodedCbor, TestError> {
    let transcript = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        IsoEncodingProfile::Iso2021,
    )?;
    let cfg = MdocIssueConfig::new(
        doc_type,
        ValidityInfo {
            signed,
            valid_from: signed,
            valid_until: until,
            expected_update: None,
        },
        transcript.reader_key().unverified_key_cbor().to_vec(),
    );
    let elements = [MdocElement {
        namespace: "n".into(),
        element_identifier: "age_over_21".into(),
        element_value_cbor: vec![0xf5],
        random: Vec::new(),
    }];
    let mut secret = zeroize::Zeroizing::new([0; 32]);
    *secret.last_mut().ok_or(wire::TestError::Missing)? = 2;
    let certificates = [trust::LEAF.to_vec()];
    let signer = CoseX5ChainIssuerAuthSigner {
        algorithm: cose::CoseSignatureAlgorithm::Es256,
        private_key: secret.as_slice(),
        kid: None,
        x5chain_der: &certificates,
    };
    let (mut document, _mso) =
        ssi_mdoc::issue::build_mso_mdoc_with_random(&cfg, &elements, &signer, &mut FixtureRandom)?;
    if tamper {
        *document
            .issuer_signed
            .issuer_auth
            .last_mut()
            .ok_or(TestError::Fixture)? ^= 1;
    }
    let issuer = zeroize::Zeroizing::new(encode_mdoc_issuer_signed_cbor(&document)?);
    Ok(wire::response(doc_type, &issuer)?)
}

#[test]
fn actual_path_and_current_status_compose_with_ssi_signature_digest_and_validity()
-> Result<(), TestError> {
    let body = response("org.iso.18013.5.1.mDL", false, trust::SIGNED, 1_700_003_600)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let response = UnverifiedDeviceResponse::parse::<65536>(body.as_bytes(), profile)?;
        let document = response.document_at(0)?.ok_or(TestError::Fixture)?;
        let input = prepare_ssi_issuer_input(&document)?;
        let status = trust::Status::new(None);
        let proof = authenticate_ssi_issuer_with_trust(
            &input,
            trust::NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            trust::configured,
            &SsiCertificateSignatures,
            &status,
        )?;
        assert!(core::ptr::eq(proof.input(), &input));
        assert_eq!(
            proof.verified_document().doc_type(),
            "org.iso.18013.5.1.mDL"
        );
        assert_eq!(
            proof.context().scope(),
            IssuerCertificateScope::MobileDrivingLicence
        );
        assert_eq!(proof.context().evaluated_at(), trust::NOW);
        assert_eq!(status.seen_time.get(), trust::NOW);
        assert_eq!(
            proof
                .context()
                .decision()
                .chain()
                .ok_or(TestError::Fixture)?
                .certs[0]
                .der,
            trust::LEAF
        );
    }
    Ok(())
}

#[test]
fn certificate_revocation_rejection_remains_a_precise_trust_error() -> Result<(), TestError> {
    let body = response("org.iso.18013.5.1.mDL", false, trust::SIGNED, 1_700_003_600)?;
    let response =
        UnverifiedDeviceResponse::parse::<65536>(body.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let document = response.document_at(0)?.ok_or(TestError::Fixture)?;
    let input = prepare_ssi_issuer_input(&document)?;
    for (reason, expected) in [
        (StatusCheckError::Revoked, IssuerTrustErrorReason::Revoked),
        (
            StatusCheckError::Unavailable,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
    ] {
        let status = trust::Status::new(Some(reason));
        let error = authenticate_ssi_issuer_with_trust(
            &input,
            trust::NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            trust::configured,
            &SsiCertificateSignatures,
            &status,
        )
        .err()
        .ok_or(TestError::Fixture)?;
        assert_eq!(
            error.reason(),
            VerificationErrorReason::IssuerCertificateTrust(expected.into())
        );
        assert_eq!(status.seen_time.get(), trust::NOW);
    }
    Ok(())
}

#[test]
fn trusted_certificate_path_cannot_replace_issuer_signature_or_mso_validity()
-> Result<(), TestError> {
    for (tamper, signed, until, now) in [
        (true, trust::SIGNED, 1_700_003_600, trust::NOW),
        (false, trust::SIGNED, 1_700_000_100, trust::NOW),
        (false, 1_699_999_899, 1_700_003_600, trust::NOW),
    ] {
        let body = response("org.iso.18013.5.1.mDL", tamper, signed, until)?;
        let response =
            UnverifiedDeviceResponse::parse::<65536>(body.as_bytes(), IsoEncodingProfile::Iso2021)?;
        let document = response.document_at(0)?.ok_or(TestError::Fixture)?;
        let input = prepare_ssi_issuer_input(&document)?;
        let status = trust::Status::new(None);
        let error = authenticate_ssi_issuer_with_trust(
            &input,
            now,
            IssuerCertificateScope::MobileDrivingLicence,
            trust::configured,
            &SsiCertificateSignatures,
            &status,
        )
        .err()
        .ok_or(TestError::Fixture)?;
        if signed < trust::SIGNED {
            assert_eq!(
                error.reason(),
                VerificationErrorReason::IssuerCertificateTrust(
                    IssuerTrustErrorReason::PathRejected.into()
                )
            );
        } else {
            assert_eq!(
                error.reason(),
                VerificationErrorReason::IssuerAuthenticationFailed
            );
            assert_eq!(status.calls.get(), 1);
        }
    }
    Ok(())
}

#[test]
fn mdl_scope_is_not_silently_applied_to_generic_documents() -> Result<(), TestError> {
    let body = response("org.example.generic", false, trust::SIGNED, 1_700_003_600)?;
    let response =
        UnverifiedDeviceResponse::parse::<65536>(body.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let document = response.document_at(0)?.ok_or(TestError::Fixture)?;
    let input = prepare_ssi_issuer_input(&document)?;
    let status = trust::Status::new(None);
    let error = authenticate_ssi_issuer_with_trust(
        &input,
        trust::NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        trust::configured,
        &SsiCertificateSignatures,
        &status,
    )
    .err()
    .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason(), VerificationErrorReason::IssuerScopeMismatch);
    assert_eq!(status.calls.get(), 0);
    assert!(
        authenticate_ssi_issuer_with_trust(
            &input,
            trust::NOW,
            IssuerCertificateScope::GenericMdoc,
            trust::configured,
            &SsiCertificateSignatures,
            &status
        )
        .is_ok()
    );
    Ok(())
}
