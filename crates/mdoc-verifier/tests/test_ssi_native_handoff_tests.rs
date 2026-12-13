// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Existing SSI verification consumes prepared input without a replacement verifier.

#[path = "support/create_ssi_input.rs"]
mod support;
use codec_cbor::general::{LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};
use mdoc_core::{
    IsoEncodingProfile, ProximityHandoverMethod, UnverifiedDeviceResponse,
    UnverifiedProximityTranscript,
};
use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider};
use mdoc_verifier::prepare_ssi_issuer_input;
use ssi_mdoc::{
    CoseIssuerAuthSigner, IssuerAuthSigner, MdocEnvelopeError, verify_issuer_signed_mdoc,
};
use thiserror::Error;
#[derive(Debug, Error)]
enum NativeTestError {
    #[error("synthetic digest failed")]
    Crypto(#[from] mdoc_crypto::CryptoError),
    #[error("synthetic fixture failed")]
    Fixture(#[from] support::TestError),
    #[error("synthetic shared issuer operation failed")]
    Shared(#[from] MdocEnvelopeError),
    #[error("reader wire failed")]
    Reader(#[from] mdoc_core::ReaderError),
    #[error("reader input preparation failed")]
    Adapter(#[from] mdoc_verifier::VerificationError),
}
#[test]
fn existing_ssi_signature_digest_and_validity_checks_consume_prepared_input()
-> Result<(), NativeTestError> {
    // Synthetic pinned-key fixture, not certificate-path or holder authentication.
    // Scalar 1 has the standard P-256 generator as its public point.
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    let last = secret.last_mut().ok_or(support::TestError::Missing)?;
    *last = 1;
    let public = hex_literal::hex!(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    );
    let transcript = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        IsoEncodingProfile::Iso2021,
    )?;
    let item = support::item(0, "age_over_18")?;
    let parsed = mdoc_core::IssuerSignedItemBytes::parse::<4096>(
        item.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let digest = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, item.as_bytes())?;
    let device_key = frame_exact(
        transcript.reader_key().unverified_key_cbor(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )
    .map_err(support::TestError::Codec)?;
    let signed = ValueRef::Text("2023-11-14T22:13:20Z");
    let until = ValueRef::Text("2023-11-15T00:13:20Z");
    let validity = [
        MapEntry::new(ValueRef::Text("signed"), ValueRef::Tag(0, &signed)),
        MapEntry::new(ValueRef::Text("validFrom"), ValueRef::Tag(0, &signed)),
        MapEntry::new(ValueRef::Text("validUntil"), ValueRef::Tag(0, &until)),
    ];
    let digests = [MapEntry::new(
        ValueRef::Unsigned(0),
        ValueRef::Bytes(digest.as_bytes()),
    )];
    let namespaces = [MapEntry::new(ValueRef::Text("n"), ValueRef::Map(&digests))];
    let key_info = [MapEntry::new(
        ValueRef::Text("deviceKey"),
        ValueRef::Received(&device_key),
    )];
    let mso = support::encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("digestAlgorithm"), ValueRef::Text("SHA-256")),
        MapEntry::new(
            ValueRef::Text("docType"),
            ValueRef::Text("org.example.mdoc"),
        ),
        MapEntry::new(ValueRef::Text("valueDigests"), ValueRef::Map(&namespaces)),
        MapEntry::new(ValueRef::Text("deviceKeyInfo"), ValueRef::Map(&key_info)),
        MapEntry::new(ValueRef::Text("validityInfo"), ValueRef::Map(&validity)),
    ]))?;
    let mso_bytes = ValueRef::Bytes(mso.as_bytes());
    let mso = support::encoded(&ValueRef::Tag(24, &mso_bytes))?;
    let signer = CoseIssuerAuthSigner {
        alg: cose::Algorithm::P256,
        private_key: secret.as_slice(),
        kid: None,
    };
    let auth = zeroize::Zeroizing::new(signer.sign_issuer_auth(mso.as_bytes())?);
    let frame = frame_exact(
        parsed.as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )
    .map_err(support::TestError::Codec)?;
    let namespaces = support::encoded(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("n"),
        ValueRef::Array(&[ValueRef::Received(&frame)]),
    )]))?;
    let issuer = support::issuer(Some(namespaces.as_bytes()), &auth)?;
    let bytes = support::response("org.example.mdoc", issuer.as_bytes())?;
    let changed = support::item(0, "age_over_21")?;
    let changed_frame = frame_exact(
        changed.as_bytes(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )
    .map_err(support::TestError::Codec)?;
    let changed_namespaces = support::encoded(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("n"),
        ValueRef::Array(&[ValueRef::Received(&changed_frame)]),
    )]))?;
    let changed_issuer = support::issuer(Some(changed_namespaces.as_bytes()), &auth)?;
    let changed_response = support::response("org.example.mdoc", changed_issuer.as_bytes())?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let response = UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), profile)?;
        let doc = response
            .document_at(0)?
            .ok_or(support::TestError::Missing)?;
        let prepared = prepare_ssi_issuer_input(&doc)?;
        let verified = verify_issuer_signed_mdoc(
            prepared.ssi_document(),
            |algorithm, _| {
                if algorithm == cose::Algorithm::P256 {
                    Some(public.to_vec())
                } else {
                    None
                }
            },
            1_700_000_001,
        )?;
        assert_eq!(verified.doc_type(), doc.document_type().as_str());
        let rejected =
            verify_issuer_signed_mdoc(prepared.ssi_document(), |_, _| None, 1_700_000_001);
        assert_eq!(
            rejected.err().map(
                ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from
            ),
            Some(MdocEnvelopeError::InvalidSignature.into())
        );
        assert!(matches!(
            verify_issuer_signed_mdoc(
                prepared.ssi_document(),
                |_, _| Some(public.to_vec()),
                1_700_007_200
            ),
            Err(MdocEnvelopeError::Expired)
        ));
        // Preparation checks mapping, not integrity. The existing SSI verifier
        // must reject the changed item against the unchanged signed digest map.
        let changed_root =
            UnverifiedDeviceResponse::parse::<65536>(changed_response.as_bytes(), profile)?;
        let changed_doc = changed_root
            .document_at(0)?
            .ok_or(support::TestError::Missing)?;
        let changed_input = prepare_ssi_issuer_input(&changed_doc)?;
        assert!(matches!(
            verify_issuer_signed_mdoc(
                changed_input.ssi_document(),
                |_, _| Some(public.to_vec()),
                1_700_000_001
            ),
            Err(MdocEnvelopeError::InvalidDigest)
        ));
    }
    Ok(())
}
