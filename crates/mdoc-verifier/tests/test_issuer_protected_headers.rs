// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact protected issuer headers through signature, trust and MSO authentication.

#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;

use codec_cbor::general::{EncodedCbor, MapEntry, ValueRef};
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_trust::{IssuerCertificateScope, SsiCertificateSignatures};
use mdoc_verifier::{
    VerificationErrorReason, authenticate_ssi_issuer_with_trust, bind_ssi_authenticated_mso,
    prepare_ssi_issuer_input,
};
use zeroize::Zeroizing;

const ALGORITHM_ONLY: &[u8] = b"\xa1\x01\x26";
const ALGORITHM_THEN_KEY_ID: &[u8] = b"\xa2\x01\x26\x04\x42\x01\x02";
const KEY_ID_THEN_ALGORITHM: &[u8] = b"\xa2\x04\x42\x01\x02\x01\x26";
const CHANGED_KEY_ID: &[u8] = b"\xa2\x01\x26\x04\x42\x01\x03";
const EXTENSION_HEADER: &[u8] = b"\xa2\x01\x26\x19\x03\xe8\xf6";

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("synthetic issuer fixture failed")]
    Fixture(#[from] fixture::TestError),
    #[error("synthetic wire fixture failed")]
    Wire(#[from] fixture::wire::TestError),
    #[error("synthetic signing failed")]
    Primitive(#[from] crypto_core::CryptoError),
    #[error("reader parsing failed")]
    Reader(#[from] mdoc_core::ReaderError),
    #[error("issuer verification failed")]
    Verification(#[from] mdoc_verifier::VerificationError),
    #[error("synthetic fixture component missing")]
    Missing,
}

struct Fixture {
    response: EncodedCbor,
    issuer_auth: EncodedCbor,
    mso: Zeroizing<Vec<u8>>,
}

fn signed_response(signed_headers: &[u8], received_headers: &[u8]) -> Result<Fixture, TestError> {
    let base = fixture::fixture(fixture::Mode::Common, fixture::Grant::Absent, None)?;
    let base_response = UnverifiedDeviceResponse::parse::<65536>(
        base.response.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let document = base_response.document_at(0)?.ok_or(TestError::Missing)?;
    let namespaces = document
        .issuer_signed()
        .namespaces()
        .ok_or(TestError::Missing)?;

    // RFC 9052 section 4.4 signs the received protected byte string, including
    // its ordering and noncritical parameters, rather than a reconstructed map.
    let signing_input = fixture::wire::encoded(&ValueRef::Array(&[
        ValueRef::Text("Signature1"),
        ValueRef::Bytes(signed_headers),
        ValueRef::Bytes(&[]),
        ValueRef::Bytes(&base.mso),
    ]))?;
    let mut private = Zeroizing::new([0; 32]);
    *private.last_mut().ok_or(TestError::Missing)? = 2;
    let signature = Zeroizing::new(crypto_p256::sign_p256_sha256_message_low_s_der(
        private.as_slice(),
        signing_input.as_bytes(),
    )?);
    let raw = Zeroizing::new(crypto_p256::p256_ecdsa_der_to_jose_signature(&signature)?);
    let unprotected = [MapEntry::new(
        ValueRef::Unsigned(33),
        ValueRef::Bytes(trust::LEAF),
    )];
    let issuer_auth = fixture::wire::encoded(&ValueRef::Array(&[
        ValueRef::Bytes(received_headers),
        ValueRef::Map(&unprotected),
        ValueRef::Bytes(&base.mso),
        ValueRef::Bytes(raw.as_slice()),
    ]))?;
    let issuer = fixture::wire::issuer(Some(namespaces.as_encoded()), issuer_auth.as_bytes())?;
    let response = fixture::wire::response(fixture::TYPE, issuer.as_bytes())?;
    Ok(Fixture {
        response,
        issuer_auth,
        mso: base.mso,
    })
}

#[test]
fn extra_and_reordered_protected_headers_survive_authenticated_issuer_handoff()
-> Result<(), TestError> {
    for headers in [
        ALGORITHM_ONLY,
        ALGORITHM_THEN_KEY_ID,
        KEY_ID_THEN_ALGORITHM,
        EXTENSION_HEADER,
    ] {
        let fixture = signed_response(headers, headers)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let response =
                UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
            let document = response.document_at(0)?.ok_or(TestError::Missing)?;
            let input = prepare_ssi_issuer_input(&document)?;
            assert_eq!(
                input.ssi_document().issuer_signed.issuer_auth.as_slice(),
                fixture.issuer_auth.as_bytes()
            );
            let status = trust::Status::new(None);
            let authenticated = authenticate_ssi_issuer_with_trust(
                &input,
                trust::NOW,
                IssuerCertificateScope::MobileDrivingLicence,
                trust::configured,
                &SsiCertificateSignatures,
                &status,
            )?;
            let mso = bind_ssi_authenticated_mso(&authenticated)?;
            assert_eq!(mso.as_encoded(), fixture.mso.as_slice());
            assert_eq!(status.calls.get(), 1);
        }
    }
    Ok(())
}

#[test]
fn dropping_reordering_or_changing_a_signed_header_never_authenticates() -> Result<(), TestError> {
    for replacement in [ALGORITHM_ONLY, KEY_ID_THEN_ALGORITHM, CHANGED_KEY_ID] {
        let fixture = signed_response(ALGORITHM_THEN_KEY_ID, replacement)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let response =
                UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
            let document = response.document_at(0)?.ok_or(TestError::Missing)?;
            let input = prepare_ssi_issuer_input(&document)?;
            let status = trust::Status::new(None);
            let rejected = authenticate_ssi_issuer_with_trust(
                &input,
                trust::NOW,
                IssuerCertificateScope::MobileDrivingLicence,
                trust::configured,
                &SsiCertificateSignatures,
                &status,
            );
            assert_eq!(
                rejected.err().map(|error| error.reason()),
                Some(VerificationErrorReason::IssuerAuthenticationFailed)
            );
        }
    }
    Ok(())
}
