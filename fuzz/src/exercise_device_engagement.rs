// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES, exercise_retrieval_methods};
use mdoc_core::{
    ErrorReason, HandoverCapture, IsoEncodingProfile, QrDeviceEngagement, ReaderError,
    Tag24ErrorReason, UnverifiedDeviceEngagement, VersionErrorReason, WireErrorReason,
    match_proximity_engagement,
};

fn rejected(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract)
        | ErrorReason::Tag24(Tag24ErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::Tag24(_)
        | ErrorReason::Version(_)
        | ErrorReason::Retrieval(_)
        | ErrorReason::Engagement(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow
        | ErrorReason::InvalidBase64Url => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}
fn checked(view: &UnverifiedDeviceEngagement<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    for span in [
        view.version().as_str().as_bytes(),
        view.security().as_encoded(),
        view.security().cipher_suite_cbor(),
        view.security().e_device_key_bytes().as_encoded(),
        view.security().unverified_device_key_cbor(),
    ] {
        check_original_span(input, span)?;
    }
    for span in [
        view.legacy_server_retrieval_cbor(),
        view.protocol_info_cbor(),
        view.origin_infos_cbor(),
    ]
    .into_iter()
    .flatten()
    {
        check_original_span(input, span)?;
    }
    if let Some(capabilities) = view.capabilities() {
        check_original_span(input, capabilities.as_encoded())?;
    }
    if let Some(methods) = view.retrieval_methods() {
        check_original_span(input, methods.as_encoded())?;
        exercise_retrieval_methods(methods.as_encoded())?;
    }
    let capture = if view.retrieval_methods().is_some() {
        HandoverCapture::qr()
    } else {
        HandoverCapture::nfc_static(b"synthetic-select")
            .map_err(|_| InvariantReason::ProviderFailure)?
    };
    let encoded = capture
        .encode::<64>()
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let handover = encoded
        .view(view.encoding_profile())
        .map_err(|_| InvariantReason::ProviderFailure)?;
    match match_proximity_engagement(view, &capture, &handover) {
        Ok(context) => {
            if !core::ptr::eq(context.engagement(), view)
                || !core::ptr::eq(context.capture(), &capture)
                || !core::ptr::eq(context.handover(), &handover)
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
        Err(error)
            if error.reason() == ErrorReason::Version(VersionErrorReason::UnsupportedMajor)
                && view.version().ensure_supported_major().is_err() => {}
        Err(_) => return Err(InvariantReason::ProviderFailure.into()),
    }
    Ok(())
}
/// Exercise exact engagement, embedded key maps, QR ownership and acquisition context.
/// No key/crypto capability, authenticated origin, session or peer is accepted.
///
/// # Errors
/// Returns fixed span/parent/context or rejection-domain invariant failures.
pub fn exercise_device_engagement(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        match UnverifiedDeviceEngagement::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(view) => checked(&view, input)?,
            Err(error) => rejected(error)?,
        }
        match QrDeviceEngagement::decode(input, profile) {
            Ok(owner) => {
                let view = owner
                    .engagement()
                    .map_err(|_| InvariantReason::ProviderFailure)?;
                checked(&view, owner.as_encoded())?;
            }
            Err(error) => rejected(error)?,
        }
    }
    Ok(())
}
