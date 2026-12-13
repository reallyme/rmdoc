// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::support::TestError;
use codec_cbor::general::{LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode, frame_exact};
use mdoc_core::{
    HandoverCapture, IsoEncodingProfile, ProximityEngagementContext, ProximityHandoverMethod,
    UnverifiedDeviceEngagement, UnverifiedProximityTranscript, match_proximity_engagement,
};
pub const UUID_A: [u8; 16] = hex_literal::hex!("12345678123456789234567812345678");
pub const UUID_B: [u8; 16] = hex_literal::hex!("12345678123456789234567812345679");
pub fn with_context<T>(
    profile: IsoEncodingProfile,
    method: ProximityHandoverMethod,
    wide: bool,
    test: impl FnOnce(&ProximityEngagementContext<'_>) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let original = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        IsoEncodingProfile::Iso2021,
    )?;
    let source = original
        .engagement()
        .security()
        .e_device_key_bytes()
        .as_encoded();
    let mut key = zeroize::Zeroizing::new(Vec::new());
    if wide {
        key.extend_from_slice(&[0xd9, 0, 24]);
        key.extend_from_slice(
            source
                .get(2..)
                .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?,
        );
    } else {
        key.extend_from_slice(source);
    }
    let key = frame_exact(&key, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let security = [ValueRef::Unsigned(1), ValueRef::Received(&key)];
    let options = [
        MapEntry::new(ValueRef::Unsigned(0), ValueRef::Bool(true)),
        MapEntry::new(ValueRef::Unsigned(1), ValueRef::Bool(true)),
        MapEntry::new(ValueRef::Unsigned(10), ValueRef::Bytes(&UUID_A)),
        MapEntry::new(ValueRef::Unsigned(11), ValueRef::Bytes(&UUID_B)),
    ];
    let triple = [
        ValueRef::Unsigned(2),
        ValueRef::Unsigned(1),
        ValueRef::Map(&options),
    ];
    let methods = [ValueRef::Array(&triple)];
    let fields = [
        MapEntry::new(ValueRef::Unsigned(0), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Unsigned(1), ValueRef::Array(&security)),
        MapEntry::new(ValueRef::Unsigned(2), ValueRef::Array(&methods)),
    ];
    let fields = if method == ProximityHandoverMethod::Qr {
        fields.as_slice()
    } else {
        fields
            .get(..2)
            .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?
    };
    let root = encode(
        &ValueRef::Map(fields),
        Profile::received(),
        Limits::default(),
    )?;
    let engagement = UnverifiedDeviceEngagement::parse::<4096>(root.as_bytes(), profile)?;
    // Native NDEF acquisition is deliberately an injected synthetic boundary here.
    let capture = match method {
        ProximityHandoverMethod::Qr => HandoverCapture::qr(),
        ProximityHandoverMethod::NfcStatic => HandoverCapture::nfc_static(b"synthetic-select")?,
        ProximityHandoverMethod::NfcNegotiated => {
            HandoverCapture::nfc_negotiated(b"synthetic-select", b"synthetic-request")?
        }
    };
    let handover = capture.encode::<1024>()?;
    let handover = handover.view(profile)?;
    let context = match_proximity_engagement(&engagement, &capture, &handover)?;
    test(&context)
}
