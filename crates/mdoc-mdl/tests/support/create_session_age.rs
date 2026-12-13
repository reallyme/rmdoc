// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    create_profile as fixture,
    support::{TestError, encoded},
};
use codec_cbor::general::{
    EncodedCbor, Frame, LengthPolicy, Limits, MapEntry, ValueRef, frame_exact,
};
use mdoc_core::{
    EncodedProximityTranscript, HandoverCapture, IsoEncodingProfile, ProximityHandoverMethod,
    UnverifiedDeviceResponse, UnverifiedProximityTranscript, encode_proximity_transcript,
    match_proximity_engagement,
};
use mdoc_crypto::{ReallyMeCrypto, Sign1Limits, Sign1Suite};
use mdoc_trust::SsiCertificateSignatures;
use mdoc_verifier::RequestAuthenticationPolicy;
use zeroize::Zeroizing;

pub const MAX: usize = 65536;

#[path = "create_batch_issuers.rs"]
mod create_batch_issuers;
pub use create_batch_issuers::{Issuers, SUITES};

pub fn authentication_policy(
    status: &crate::certificate::Status,
    now: u64,
) -> RequestAuthenticationPolicy<
    '_,
    <ReallyMeCrypto as mdoc_crypto::P256KeyAgreementProvider>::KeyPair,
> {
    RequestAuthenticationPolicy {
        now,
        certificate_signatures: &SsiCertificateSignatures,
        certificate_status: status,
        issuers: &Issuers,
        device_suites: SUITES,
        device_limits: Sign1Limits::default(),
        reader_key: None,
    }
}

pub fn with_session<T>(
    profile: IsoEncodingProfile,
    run: impl FnOnce(&EncodedProximityTranscript<'_>) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let raw = UnverifiedProximityTranscript::parse::<MAX>(
        include_bytes!("../../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        profile,
    )?;
    let capture = HandoverCapture::qr();
    let handover = capture.encode::<MAX>()?;
    let view = handover.view(profile)?;
    let context = match_proximity_engagement(raw.engagement(), &capture, &view)?;
    let transcript = encode_proximity_transcript::<MAX>(&context, raw.reader_key())?;
    run(&transcript)
}
fn framed(bytes: &[u8]) -> Result<Frame<'_>, TestError> {
    Ok(frame_exact(
        bytes,
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?)
}

pub fn signed_response(
    fields: &[(&str, &str, ValueRef<'_>)],
    transcript: &EncodedProximityTranscript<'_>,
    scalar: u8,
) -> Result<EncodedCbor, TestError> {
    let view = transcript.view()?;
    signed_response_for_transcript(
        fields,
        transcript.context().engagement().encoding_profile(),
        view.transcript().as_encoded(),
        scalar,
    )
}
pub fn signed_response_for_transcript(
    fields: &[(&str, &str, ValueRef<'_>)],
    profile: IsoEncodingProfile,
    transcript: &[u8],
    scalar: u8,
) -> Result<EncodedCbor, TestError> {
    let base = fixture::signed_response_for_issuer_suite(
        fields,
        "2023-11-15T00:13:20Z",
        false,
        crate::certificate::LEAF,
        Sign1Suite::Es256P256,
    )?;
    let root = UnverifiedDeviceResponse::parse::<MAX>(base.as_bytes(), profile)?;
    let document = root.document_at(0)?.ok_or(TestError::Missing)?;
    let issuer = framed(document.issuer_signed().as_encoded())?;
    let namespaces = framed(document.device_signed().namespaces().as_encoded())?;
    let original_transcript = framed(transcript)?;
    // Specify the holder's detached content independently of the reader encoder.
    let data = encoded(&ValueRef::Array(&[
        ValueRef::Text("DeviceAuthentication"),
        ValueRef::Received(&original_transcript),
        ValueRef::Text(mdoc_mdl::MDL_DOCUMENT_TYPE),
        ValueRef::Received(&namespaces),
    ]))?;
    let payload = encoded(&ValueRef::Tag(24, &ValueRef::Bytes(data.as_bytes())))?;
    let signature = cose::cose_sign1_detached_with_signer(
        &Signer(scalar),
        payload.as_bytes(),
        None,
        &[],
        Default::default(),
    )?;
    let signature = framed(&signature)?;
    let authentication = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Received(&signature),
    )];
    let device = [
        MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Received(&namespaces),
        ),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&authentication)),
    ];
    encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(
            ValueRef::Text("documents"),
            ValueRef::Array(&[ValueRef::Map(&[
                MapEntry::new(
                    ValueRef::Text("docType"),
                    ValueRef::Text(mdoc_mdl::MDL_DOCUMENT_TYPE),
                ),
                MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Received(&issuer)),
                MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&device)),
            ])]),
        ),
    ]))
}
struct Signer(u8);
impl cose::CoseSigner for Signer {
    fn algorithm(&self) -> cose::Algorithm {
        cose::Algorithm::P256
    }
    fn cose_algorithm(&self) -> Result<cose::CoseSignatureAlgorithm, cose::CoseSignerError> {
        Ok(cose::CoseSignatureAlgorithm::Es256)
    }
    fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, cose::CoseSignerError> {
        let mut secret = Zeroizing::new([0; 32]);
        *secret.last_mut().ok_or(cose::CoseSignerError::Backend)? = self.0;
        crypto_p256::sign_p256_sha256_message_low_s_der(secret.as_slice(), message)
            .map(Zeroizing::new)
            .map_err(|_| cose::CoseSignerError::Backend)
    }
}
