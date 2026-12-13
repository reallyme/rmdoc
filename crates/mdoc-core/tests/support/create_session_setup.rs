// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, FloatPolicy, LengthPolicy, Limits, MapEntry, MapOrdering, Profile,
    Serialization, ValueRef, encode, frame_exact,
};
use mdoc_core::{
    EncodedProximityTranscript, ErrorReason, HandoverCapture, IsoEncodingProfile,
    ProximityEngagementContext, ProximityHandoverMethod, ReaderError, SessionSetupErrorReason,
    UnverifiedDeviceEngagement, UnverifiedReaderKeyBytes, encode_proximity_transcript,
    match_proximity_engagement,
};
use thiserror::Error;
pub const KEY: &[u8] = include_bytes!("../../../../fuzz/seeds/session_setup/reader-key");
#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic session codec operation failed")]
    Codec(#[from] CborError),
    #[error("session model operation failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic session view missing")]
    Missing,
}
pub fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    let profile = Profile::new(
        Serialization::Received,
        LengthPolicy::DefiniteOnly,
        FloatPolicy::All,
        MapOrdering::Received,
    )?;
    Ok(encode(value, profile, Limits::default())?)
}
#[allow(
    dead_code,
    reason = "shared fixture helpers serve separate integration binaries"
)]
pub fn setup(key: &[u8], data: &[u8]) -> Result<EncodedCbor, TestError> {
    let key = frame_exact(key, Limits::default(), LengthPolicy::DefiniteOnly)?;
    encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("eReaderKey"), ValueRef::Received(&key)),
        MapEntry::new(ValueRef::Text("data"), ValueRef::Bytes(data)),
    ]))
}
#[allow(
    dead_code,
    reason = "shared fixture helpers serve separate integration binaries"
)]
pub fn with_local<T>(
    profile: IsoEncodingProfile,
    method: ProximityHandoverMethod,
    key: &[u8],
    test: impl FnOnce(
        &EncodedProximityTranscript<'_>,
        &ProximityEngagementContext<'_>,
        &UnverifiedReaderKeyBytes<'_>,
    ) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let capture = match method {
        ProximityHandoverMethod::Qr => HandoverCapture::qr(),
        ProximityHandoverMethod::NfcStatic => HandoverCapture::nfc_static(&[1])?,
        ProximityHandoverMethod::NfcNegotiated => HandoverCapture::nfc_negotiated(&[1], &[2])?,
    };
    let root = match method {
        ProximityHandoverMethod::Qr => {
            include_bytes!("../../../../fuzz/seeds/device_engagement/qr-root").as_slice()
        }
        _ => include_bytes!("../../../../fuzz/seeds/device_engagement/nfc-root").as_slice(),
    };
    let root = UnverifiedDeviceEngagement::parse::<4096>(root, profile)?;
    let handover_owner = capture.encode::<1024>()?;
    let handover = handover_owner.view(profile)?;
    let context = match_proximity_engagement(&root, &capture, &handover)?;
    let key = UnverifiedReaderKeyBytes::parse::<4096>(key, profile)?;
    let expected = encode_proximity_transcript::<4096>(&context, &key)?;
    test(&expected, &context, &key)
}
pub fn reason(reason: SessionSetupErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::SessionSetup(reason))
}
