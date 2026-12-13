// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Independent holder Mac0 construction using shared crypto and original issuer bytes.
use crate::support::TestError;
use codec_cbor::general::{
    EncodedCbor, LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode, frame_exact,
};
use mdoc_core::{EncodedProximityTranscript, UnverifiedDeviceResponse};
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, DigestAlgorithm, GcmNonce, HkdfInput, HkdfSha256Provider,
    ReallyMeCrypto, Sha2DigestProvider,
};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;
fn make(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(value, Profile::preferred(), Limits::default())?)
}
pub fn replace(
    wire: &[u8],
    transcript: &EncodedProximityTranscript<'_>,
    shared: &HkdfInput,
) -> Result<EncodedCbor, TestError> {
    let root = UnverifiedDeviceResponse::parse::<65536>(
        wire,
        transcript.context().engagement().encoding_profile(),
    )?;
    let document = root.document_at(0)?.ok_or(TestError::Missing)?;
    let namespaces = frame_exact(
        document.device_signed().namespaces().as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let session = transcript.view()?;
    let raw = frame_exact(
        session.transcript().as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let fields = [
        ValueRef::Text("DeviceAuthentication"),
        ValueRef::Received(&raw),
        ValueRef::Text(document.document_type().as_str()),
        ValueRef::Received(&namespaces),
    ];
    let payload = make(&ValueRef::Array(&fields))?;
    let payload = make(&ValueRef::Tag(24, &ValueRef::Bytes(payload.as_bytes())))?;
    let salt = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, transcript.as_encoded())?;
    let material =
        ReallyMeCrypto.derive_hkdf_sha256::<32>(shared, Some(salt.as_bytes()), b"EMacKey")?;
    let key = crypto_hmac::HmacKey::from_slice(material.expose_secret())
        .map_err(|_| TestError::Missing)?;
    let protected = b"\xa1\x01\x05";
    let structure = make(&ValueRef::Array(&[
        ValueRef::Text("MAC0"),
        ValueRef::Bytes(protected),
        ValueRef::Bytes(&[]),
        ValueRef::Bytes(payload.as_bytes()),
    ]))?;
    let tag = crypto_hmac::authenticate(
        crypto_core::MacAlgorithm::HmacSha256,
        &key,
        structure.as_bytes(),
    )
    .map_err(|_| TestError::Missing)?;
    let auth = make(&ValueRef::Array(&[
        ValueRef::Bytes(protected),
        ValueRef::Map(&[]),
        ValueRef::Null,
        ValueRef::Bytes(tag.as_bytes()),
    ]))?;
    let auth = frame_exact(
        auth.as_bytes(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let issuer = frame_exact(
        document.issuer_signed().as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let authentication = [MapEntry::new(
        ValueRef::Text("deviceMac"),
        ValueRef::Received(&auth),
    )];
    let signed = [
        MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Received(&namespaces),
        ),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&authentication)),
    ];
    let document = [
        MapEntry::new(
            ValueRef::Text("docType"),
            ValueRef::Text(document.document_type().as_str()),
        ),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Received(&issuer)),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&signed)),
    ];
    let documents = [ValueRef::Map(&document)];
    make(&ValueRef::Map(&[
        MapEntry::new(
            ValueRef::Text("version"),
            ValueRef::Text(root.version().as_str()),
        ),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("documents"), ValueRef::Array(&documents)),
    ]))
}
pub fn envelope(
    body: &[u8],
    transcript: &EncodedProximityTranscript<'_>,
    shared: &HkdfInput,
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    let salt = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, transcript.as_encoded())?;
    let key = Aes256Key::from_derived(ReallyMeCrypto.derive_hkdf_sha256(
        shared,
        Some(salt.as_bytes()),
        b"SKDevice",
    )?);
    let cipher = ReallyMeCrypto.encrypt(
        &key,
        &GcmNonce::from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1])?,
        &[],
        body,
    )?;
    let value = make(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("data"), ValueRef::Bytes(cipher.as_slice())),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(20)),
    ]))?;
    Ok(Zeroizing::new(value.as_bytes().to_vec()))
}
