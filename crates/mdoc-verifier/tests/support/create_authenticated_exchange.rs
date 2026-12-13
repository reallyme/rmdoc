// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{exchange, fixture, signed, trust};
use codec_cbor::general::{
    EncodedCbor, Frame, LengthPolicy, Limits, MapEntry, ValueRef, frame_exact,
};
use cose::containers::{OptionalKeyPolicy, PeerKeyUsage, inspect_peer_key};
use crypto_hpke::base_p256;
use mdoc_core::{ResponseDocument, UnverifiedDeviceResponse};
use mdoc_crypto::{
    DigestAlgorithm, DocumentResponseKey, HkdfInput, HkdfSha256Provider, MAC256_KEY_BYTES,
    ReallyMeCrypto, Sha2DigestProvider, Sign1Limits, Sign1Suite,
};
use mdoc_trust::{IssuerCertificateScope, SsiCertificateSignatures};
use mdoc_verifier::{
    EncryptedDocumentVerification, EncryptedIssuerVerification, RequestCoveragePolicy,
    ResponseReusePolicy, UnspecifiedMultiplicity,
};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

pub(super) const MAX: usize = 65536;
pub(super) const SUITES: &[Sign1Suite] = &[Sign1Suite::Es256P256];
pub(super) const POLICY: RequestCoveragePolicy = RequestCoveragePolicy {
    unspecified_multiplicity: UnspecifiedMultiplicity::SingleDocument,
    response_reuse: ResponseReusePolicy::Forbid,
};

#[derive(Debug, thiserror::Error)]
pub(super) enum TestError {
    #[error("synthetic credential failed")]
    Fixture(#[from] fixture::TestError),
    #[error("synthetic exchange failed")]
    Exchange(#[from] exchange::TestError),
    #[error("CBOR framing failed")]
    Cbor(#[from] codec_cbor::general::CborError),
    #[error("COSE test input failed")]
    Cose(#[from] cose::CoseError),
    #[error("synthetic holder cryptographic operation failed")]
    Primitive(#[from] crypto_core::CryptoError),
    #[error("reader key or MAC operation failed")]
    Crypto(#[from] mdoc_crypto::CryptoError),
    #[error("wire processing failed")]
    Wire(#[from] mdoc_core::ReaderError),
    #[error("opening failed")]
    Open(#[from] mdoc_crypto::DocumentOpenError),
    #[error("verification failed")]
    Verify(#[from] mdoc_verifier::VerificationError),
    #[error("fixture value absent")]
    Missing,
    #[error("synthetic vector output unavailable")]
    VectorOutput,
}

pub(super) fn framed(bytes: &[u8]) -> Result<Frame<'_>, TestError> {
    Ok(frame_exact(
        bytes,
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?)
}

pub(super) fn with_document<R>(
    wire: &[u8],
    run: impl FnOnce(&ResponseDocument<'_>) -> Result<R, TestError>,
) -> Result<R, TestError> {
    let root = UnverifiedDeviceResponse::parse::<MAX>(wire, exchange::DRAFT)?;
    run(&root.document_at(0)?.ok_or(TestError::Missing)?)
}

pub(super) fn detached_payload(
    document: &ResponseDocument<'_>,
    transcript: &[u8],
) -> Result<EncodedCbor, TestError> {
    let transcript = framed(transcript)?;
    let namespaces = framed(document.device_signed().namespaces().as_encoded())?;
    // Holder fixture constructs the detached content independently of the
    // reader's encoder to check alternate transcript placement and framing.
    let data = exchange::make(&ValueRef::Array(&[
        ValueRef::Text("DeviceAuthentication"),
        ValueRef::Received(&transcript),
        ValueRef::Text(document.document_type().as_str()),
        ValueRef::Received(&namespaces),
    ]))?;
    Ok(exchange::make(&ValueRef::Tag(
        24,
        &ValueRef::Bytes(data.as_bytes()),
    ))?)
}

pub(super) fn detached_signature(
    bytes: &[u8],
    transcript: &[u8],
    scalar: u8,
) -> Result<EncodedCbor, TestError> {
    with_document(bytes, |document| {
        let ns = document.device_signed().namespaces().as_encoded();
        let detached = detached_payload(document, transcript)?;
        let signature = signed::signatures::sign(detached.as_bytes(), scalar, &[], false)?;
        Ok(signed::replace(
            bytes,
            ns,
            signature.as_slice(),
            "deviceSignature",
        )?)
    })
}

pub(super) fn detached_mac(
    bytes: &[u8],
    transcript: &[u8],
    salt_bytes: &[u8],
    reader_point: &[u8],
) -> Result<EncodedCbor, TestError> {
    detached_mac_with_headers(bytes, transcript, salt_bytes, reader_point, b"\xa1\x01\x05")
}

pub(super) fn detached_mac_with_headers(
    bytes: &[u8],
    transcript: &[u8],
    salt_bytes: &[u8],
    reader_point: &[u8],
    protected: &[u8],
) -> Result<EncodedCbor, TestError> {
    let mut device_secret = Zeroizing::new([0; 32]);
    *device_secret.last_mut().ok_or(TestError::Missing)? = 1;
    let shared = Zeroizing::new(crypto_p256::derive_p256_shared_secret(
        device_secret.as_slice(),
        reader_point,
    )?);
    let salt = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, salt_bytes)?;
    let material = ReallyMeCrypto.derive_hkdf_sha256::<MAC256_KEY_BYTES>(
        &HkdfInput::from_slice(&shared)?,
        Some(salt.as_bytes()),
        b"EMacKey",
    )?;
    let key = crypto_hmac::HmacKey::from_slice(material.expose_secret())?;
    with_document(bytes, |document| {
        let payload = detached_payload(document, transcript)?;
        let structure = exchange::make(&ValueRef::Array(&[
            ValueRef::Text("MAC0"),
            ValueRef::Bytes(protected),
            ValueRef::Bytes(&[]),
            ValueRef::Bytes(payload.as_bytes()),
        ]))?;
        let tag = crypto_hmac::authenticate(
            crypto_core::MacAlgorithm::HmacSha256,
            &key,
            structure.as_bytes(),
        )?;
        let auth = exchange::make(&ValueRef::Array(&[
            ValueRef::Bytes(protected),
            ValueRef::Map(&[]),
            ValueRef::Null,
            ValueRef::Bytes(tag.as_bytes()),
        ]))?;
        Ok(signed::replace(
            bytes,
            document.device_signed().namespaces().as_encoded(),
            auth.as_bytes(),
            "deviceMac",
        )?)
    })
}

pub(super) fn prepare_wire(
    recipient: &DocumentResponseKey,
    info: &[u8],
    encrypted: &ResponseDocument<'_>,
    plain: Option<&ResponseDocument<'_>>,
) -> Result<(EncodedCbor, EncodedCbor), TestError> {
    prepare_wire_with(recipient, info, encrypted, plain, base_p256::seal)
}

pub(super) fn prepare_wire_with(
    recipient: &DocumentResponseKey,
    info: &[u8],
    encrypted: &ResponseDocument<'_>,
    plain: Option<&ResponseDocument<'_>>,
    seal: impl FnOnce(
        &[u8],
        &[u8],
        &[u8],
    ) -> Result<base_p256::P256BaseSealed, base_p256::P256BaseError>,
) -> Result<(EncodedCbor, EncodedCbor), TestError> {
    let doc = framed(encrypted.as_encoded())?;
    let plaintext = exchange::make(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("documents"),
        ValueRef::Array(&[ValueRef::Received(&doc)]),
    )]))?;
    let public = inspect_peer_key(
        recipient.public_key_cbor(),
        PeerKeyUsage::HpkeRecipient,
        OptionalKeyPolicy::Cose,
    )?;
    let sealed = seal(public.public_material(), info, plaintext.as_bytes())?;
    let group = exchange::group(0, &sealed.enc, &sealed.ciphertext);
    let Some(plain) = plain else {
        return Ok((
            exchange::wire_response(0, &[ValueRef::Map(&group)])?,
            plaintext,
        ));
    };
    let plain = framed(plain.as_encoded())?;
    let wire = exchange::make(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(
            ValueRef::Text("documents"),
            ValueRef::Array(&[ValueRef::Received(&plain)]),
        ),
        MapEntry::new(
            ValueRef::Text("encryptedDocuments"),
            ValueRef::Array(&[ValueRef::Map(&group)]),
        ),
    ]))?;
    Ok((wire, plaintext))
}

pub(super) fn policy(status: &trust::Status) -> EncryptedDocumentVerification<'_> {
    EncryptedDocumentVerification {
        issuer: EncryptedIssuerVerification {
            now: trust::NOW,
            scope: IssuerCertificateScope::MobileDrivingLicence,
            certificate_signatures: &SsiCertificateSignatures,
            certificate_status: status,
        },
        device_suites: SUITES,
        device_limits: Sign1Limits::default(),
    }
}
