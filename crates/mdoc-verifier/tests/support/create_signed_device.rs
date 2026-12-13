// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "signed fixtures serve separate verification test binaries"
)]
use super::fixture::{Grant, Mode, TestError, fixture, fixture_with_key};
use codec_cbor::general::{EncodedCbor, LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};
use mdoc_core::{
    IsoEncodingProfile, ProximityHandoverMethod, UnverifiedDeviceResponse,
    UnverifiedProximityTranscript, encode_proximity_device_authentication,
};
use zeroize::Zeroizing;
#[path = "../../../mdoc-crypto/tests/support/create_sign1.rs"]
pub(super) mod signatures;
use super::fixture::wire;
pub const RAW: &[u8] = include_bytes!("../../../../fuzz/seeds/session_setup/public-raw");
/// Replace only the device choice/namespace container, preserving exact issuer bytes.
pub fn replace(
    base: &[u8],
    namespaces: &[u8],
    auth: &[u8],
    mechanism: &str,
) -> Result<EncodedCbor, TestError> {
    let root = UnverifiedDeviceResponse::parse::<65536>(base, IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let issuer = frame_exact(
        doc.issuer_signed().as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let namespaces = frame_exact(namespaces, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let auth = frame_exact(auth, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let choice = [MapEntry::new(
        ValueRef::Text(mechanism),
        ValueRef::Received(&auth),
    )];
    let device = [
        MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Received(&namespaces),
        ),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&choice)),
    ];
    let doc = [
        MapEntry::new(
            ValueRef::Text("docType"),
            ValueRef::Text(doc.document_type().as_str()),
        ),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Received(&issuer)),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&device)),
    ];
    Ok(wire::encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(
            ValueRef::Text("documents"),
            ValueRef::Array(&[ValueRef::Map(&doc)]),
        ),
    ]))?)
}
pub fn signed(
    profile: IsoEncodingProfile,
    grant: Grant,
    element: Option<&str>,
    wide: bool,
    scalar: u8,
) -> Result<EncodedCbor, TestError> {
    let original = fixture(Mode::Common, grant, element)?;
    sign_document(original.response.as_bytes(), profile, wide, |payload| {
        signatures::sign(payload, scalar, &[], false)
    })
}
pub fn signed_es384(profile: IsoEncodingProfile) -> Result<EncodedCbor, TestError> {
    let original = fixture_with_key(Mode::Common, Grant::Absent, None, signatures::KEY_ES384)?;
    sign_document(
        original.response.as_bytes(),
        profile,
        false,
        signatures::sign_es384,
    )
}
fn sign_document(
    original: &[u8],
    profile: IsoEncodingProfile,
    wide: bool,
    sign: impl FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, cose::CoseError>,
) -> Result<EncodedCbor, TestError> {
    let root = UnverifiedDeviceResponse::parse::<65536>(original, profile)?;
    let doc = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let ns = doc.device_signed().namespaces().as_encoded();
    let mut widened = Zeroizing::new(Vec::new());
    let ns = if wide {
        // A non-preferred tag is permitted by the selected 2021 received-byte lane.
        widened.extend_from_slice(b"\xd9\x00\x18");
        widened.extend_from_slice(ns.get(2..).ok_or(TestError::Fixture)?);
        widened.as_slice()
    } else {
        ns
    };
    let placeholder = replace(original, ns, wire::AUTH, "deviceSignature")?;
    let root = UnverifiedDeviceResponse::parse::<65536>(placeholder.as_bytes(), profile)?;
    let doc = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let transcript =
        UnverifiedProximityTranscript::parse::<4096>(RAW, ProximityHandoverMethod::Qr, profile)?;
    let payload = encode_proximity_device_authentication::<65536>(&doc, &transcript)?;
    let auth = sign(payload.as_encoded())?;
    replace(placeholder.as_bytes(), ns, &auth, "deviceSignature")
}
