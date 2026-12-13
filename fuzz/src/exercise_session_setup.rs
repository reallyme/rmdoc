// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    ErrorReason, HandoverCapture, IsoEncodingProfile, ProximityHandoverMethod as Method,
    ReaderError, SessionSetupErrorReason, Tag24ErrorReason, UnverifiedDeviceEngagement,
    UnverifiedProximityTranscript, UnverifiedProximityTranscriptBytes, UnverifiedReaderKeyBytes,
    UnverifiedSessionEstablishment, WireErrorReason, encode_proximity_transcript,
    match_proximity_engagement, match_proximity_transcript, match_session_establishment_key,
};

const MAX_FUZZ_OUTPUT_BYTES: usize = 8192;
fn rejected(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract)
        | ErrorReason::Tag24(Tag24ErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::Tag24(_)
        | ErrorReason::SessionSetup(_)
        | ErrorReason::Engagement(_)
        | ErrorReason::Handover(_)
        | ErrorReason::Retrieval(_)
        | ErrorReason::Version(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}
fn checked_raw(
    raw: &UnverifiedProximityTranscript<'_>,
    input: &[u8],
    wrapped: Option<&UnverifiedProximityTranscriptBytes<'_>>,
) -> Result<(), InvariantError> {
    for span in [
        raw.as_encoded(),
        raw.device_engagement_bytes().as_encoded(),
        raw.engagement().as_encoded(),
        raw.reader_key().as_encoded(),
        raw.reader_key().unverified_key_cbor(),
        raw.handover().as_encoded(),
    ] {
        check_original_span(input, span)?;
    }
    let handover = raw.handover();
    let capture = match handover.method() {
        Method::Qr => HandoverCapture::qr(),
        Method::NfcStatic => HandoverCapture::nfc_static(
            handover
                .select_message()
                .ok_or(InvariantReason::InvalidSchema)?,
        )
        .map_err(|_| InvariantReason::ProviderFailure)?,
        Method::NfcNegotiated => HandoverCapture::nfc_negotiated(
            handover
                .select_message()
                .ok_or(InvariantReason::InvalidSchema)?,
            handover
                .request_message()
                .ok_or(InvariantReason::InvalidSchema)?,
        )
        .map_err(|_| InvariantReason::ProviderFailure)?,
    };
    let context = match_proximity_engagement(raw.engagement(), &capture, handover)
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let expected = encode_proximity_transcript::<MAX_FUZZ_OUTPUT_BYTES>(&context, raw.reader_key())
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let local = expected
        .view()
        .map_err(|_| InvariantReason::ProviderFailure)?;
    if local.transcript().engagement().as_encoded() != raw.engagement().as_encoded()
        || local.transcript().reader_key().as_encoded() != raw.reader_key().as_encoded()
        || local.transcript().handover().as_encoded() != handover.as_encoded()
        || !core::ptr::eq(expected.context(), &context)
        || !core::ptr::eq(expected.reader_key(), raw.reader_key())
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    let matched = match_proximity_transcript(&local, &expected)
        .map_err(|_| InvariantReason::ProviderFailure)?;
    if !core::ptr::eq(matched.received(), &local) || !core::ptr::eq(matched.expected(), &expected) {
        return Err(InvariantReason::BytePreservation.into());
    }
    if let Some(wrapped) = wrapped {
        let same = wrapped.as_encoded() == expected.as_encoded();
        match match_proximity_transcript(wrapped, &expected) {
            Ok(_) if same => {}
            Err(error)
                if !same
                    && error.reason()
                        == ErrorReason::SessionSetup(
                            SessionSetupErrorReason::TranscriptMismatch,
                        ) => {}
            _ => return Err(InvariantReason::ProviderFailure.into()),
        }
    }
    Ok(())
}
fn checked_setup(
    setup: &UnverifiedSessionEstablishment<'_>,
    input: &[u8],
) -> Result<(), InvariantError> {
    for span in [
        setup.as_encoded(),
        setup.reader_key().as_encoded(),
        setup.reader_key().unverified_key_cbor(),
        setup.encrypted_request(),
    ] {
        check_original_span(input, span)?;
    }
    let profile = setup.encoding_profile();
    let root = UnverifiedDeviceEngagement::parse::<4096>(
        include_bytes!("../seeds/device_engagement/qr-root"),
        profile,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let capture = HandoverCapture::qr();
    let owner = capture
        .encode::<16>()
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let handover = owner
        .view(profile)
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let context = match_proximity_engagement(&root, &capture, &handover)
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let expected =
        encode_proximity_transcript::<MAX_FUZZ_OUTPUT_BYTES>(&context, setup.reader_key())
            .map_err(|_| InvariantReason::ProviderFailure)?;
    let matched = match_session_establishment_key(setup, &expected)
        .map_err(|_| InvariantReason::ProviderFailure)?;
    if !core::ptr::eq(matched.establishment(), setup)
        || !core::ptr::eq(matched.expected(), &expected)
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}
/// Exercise exact setup/key/raw/wrapped transcript and protected local encoding.
/// Key-map parsing and byte association never imply crypto/session acceptance.
///
/// # Errors
/// Returns fixed span/input/receipt, encoder or rejection-domain invariant failures.
pub fn exercise_session_setup(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        match UnverifiedReaderKeyBytes::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(key) => {
                check_original_span(input, key.as_encoded())?;
                check_original_span(input, key.unverified_key_cbor())?;
            }
            Err(error) => rejected(error)?,
        }
        match UnverifiedSessionEstablishment::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(setup) => checked_setup(&setup, input)?,
            Err(error) => rejected(error)?,
        }
        for method in [Method::Qr, Method::NfcStatic, Method::NfcNegotiated] {
            match UnverifiedProximityTranscript::parse::<MAX_FUZZ_INPUT_BYTES>(
                input, method, profile,
            ) {
                Ok(raw) => checked_raw(&raw, input, None)?,
                Err(error) => rejected(error)?,
            }
            match UnverifiedProximityTranscriptBytes::parse::<MAX_FUZZ_INPUT_BYTES>(
                input, method, profile,
            ) {
                Ok(wrapped) => checked_raw(wrapped.transcript(), input, Some(&wrapped))?,
                Err(error) => rejected(error)?,
            }
        }
    }
    Ok(())
}
