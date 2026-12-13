// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "synthetic transcript fixtures serve multiple test and comparison binaries"
)]
use mdoc_core::{
    EncodedProximityTranscript, HandoverCapture, IsoEncodingProfile, ProximityHandoverMethod,
    UnverifiedProximityTranscript, encode_proximity_transcript, match_proximity_engagement,
};
use mdoc_crypto::{CryptoError, HkdfInput};
use mdoc_proximity::ProximityError;
use thiserror::Error;
pub const IKM: [u8; 32] =
    hex_literal::hex!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
pub const READER1: &[u8] =
    &hex_literal::hex!("7a5893dccaa4360c41eed3a15bbb879178ba053046129faf99874f5d7083b975");
pub const READER2: &[u8] =
    &hex_literal::hex!("89ef34c52210d948876fc0b23dcdd1a8a9b6aff4c639439801f099ec9dfc3728");
pub const DEVICE1: &[u8] =
    &hex_literal::hex!("0fb86f6c215ea0c6050beef1ff4834e28bd2855c766541c2243a37ab8efaceb209");
pub const DEVICE2: &[u8] =
    &hex_literal::hex!("531af50a27a8ddc35dd2d522e37c8d0dabdd5d939acdf1d9606df70f7058ca8653");
pub const SALT: &[u8] =
    &hex_literal::hex!("825ccd62698a226ce6af0356cddd05a66de336db8c4c13ecbaeca4e1e29394c2");
#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic transport plan failed")]
    Plan(#[from] mdoc_proximity::TransportPlanError),
    #[error("synthetic NFC capacity failed")]
    Nfc(#[from] mdoc_proximity::NfcError),
    #[error("synthetic BLE operation failed")]
    Ble(#[from] mdoc_proximity::BleError),
    #[error("reader session failed")]
    Session(#[from] mdoc_proximity::SessionError),
    #[error("synthetic codec operation failed")]
    Codec(#[from] codec_cbor::general::CborError),
    #[error("synthetic reader model failed")]
    Reader(#[from] mdoc_core::ReaderError),
    #[error("synthetic cryptographic provider failed")]
    Crypto(#[from] CryptoError),
    #[error("reader cipher failed")]
    Cipher(#[from] ProximityError),
}
pub fn input() -> Result<HkdfInput, TestError> {
    Ok(HkdfInput::from_slice(&IKM)?)
}
pub fn with_transcript<T>(
    profile: IsoEncodingProfile,
    test: impl FnOnce(&EncodedProximityTranscript<'_>) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let raw = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        profile,
    )?;
    let capture = HandoverCapture::qr();
    let handover = capture.encode::<1024>()?;
    let handover = handover.view(profile)?;
    let context = match_proximity_engagement(raw.engagement(), &capture, &handover)?;
    let encoded = encode_proximity_transcript::<4096>(&context, raw.reader_key())?;
    test(&encoded)
}

impl From<mdoc_crypto::CryptoErrorReason> for TestError {
    fn from(reason: mdoc_crypto::CryptoErrorReason) -> Self {
        Self::Crypto(reason.into())
    }
}
pub fn with_raw<T>(
    profile: IsoEncodingProfile,
    bytes: &[u8],
    method: ProximityHandoverMethod,
    test: impl FnOnce(&EncodedProximityTranscript<'_>) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let raw = UnverifiedProximityTranscript::parse::<4096>(bytes, method, profile)?;
    let capture = match method {
        ProximityHandoverMethod::Qr => HandoverCapture::qr(),
        ProximityHandoverMethod::NfcStatic => HandoverCapture::nfc_static(
            raw.handover()
                .select_message()
                .ok_or(mdoc_core::ErrorReason::InvalidByteRange)
                .map_err(mdoc_core::ReaderError::from)?,
        )?,
        ProximityHandoverMethod::NfcNegotiated => HandoverCapture::nfc_negotiated(
            raw.handover()
                .select_message()
                .ok_or(mdoc_core::ErrorReason::InvalidByteRange)
                .map_err(mdoc_core::ReaderError::from)?,
            raw.handover()
                .request_message()
                .ok_or(mdoc_core::ErrorReason::InvalidByteRange)
                .map_err(mdoc_core::ReaderError::from)?,
        )?,
    };
    let handover = capture.encode::<1024>()?;
    let handover = handover.view(profile)?;
    let context = match_proximity_engagement(raw.engagement(), &capture, &handover)?;
    let encoded = encode_proximity_transcript::<4096>(&context, raw.reader_key())?;
    test(&encoded)
}
