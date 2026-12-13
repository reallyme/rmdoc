// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    ErrorReason, HandoverCapture, HandoverErrorReason, IsoEncodingProfile, ProximityHandover,
    ProximityHandoverMethod, ReaderError, WireErrorReason,
};
use zeroize::Zeroizing;

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

fn check_error(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Handover(_)
        | ErrorReason::Wire(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}

fn check_view(
    view: &ProximityHandover<'_>,
    input: &[u8],
    method: ProximityHandoverMethod,
) -> Result<(), InvariantError> {
    if view.as_encoded() != input
        || view.as_encoded().as_ptr() != input.as_ptr()
        || view.method() != method
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    if let Some(select) = view.select_message() {
        check_original_span(input, select)?;
    }
    if let Some(request) = view.request_message() {
        check_original_span(input, request)?;
    }
    let capture = match method {
        ProximityHandoverMethod::Qr => {
            if view.select_message().is_some() || view.request_message().is_some() {
                return Err(InvariantReason::BytePreservation.into());
            }
            HandoverCapture::qr()
        }
        ProximityHandoverMethod::NfcStatic => {
            if view.request_message().is_some() {
                return Err(InvariantReason::BytePreservation.into());
            }
            HandoverCapture::nfc_static(
                view.select_message()
                    .ok_or(InvariantReason::BytePreservation)?,
            )
            .map_err(|_| InvariantReason::BytePreservation)?
        }
        ProximityHandoverMethod::NfcNegotiated => HandoverCapture::nfc_negotiated(
            view.select_message()
                .ok_or(InvariantReason::BytePreservation)?,
            view.request_message()
                .ok_or(InvariantReason::BytePreservation)?,
        )
        .map_err(|_| InvariantReason::BytePreservation)?,
    };
    view.bind_capture(&capture)
        .map_err(|_| InvariantReason::BytePreservation)?;
    // Supported handover shapes contain only fixed arrays, bytes and null, whose
    // minimum encodings are required by both targets. Opaque NFC bytes stay exact.
    let output = capture
        .encode::<MAX_FUZZ_INPUT_BYTES>()
        .map_err(|_| InvariantReason::ProviderFailure)?;
    if output.as_bytes() != input || output.as_bytes().as_ptr() == input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    if let Some(select) = view.select_message() {
        let mut changed = Zeroizing::new(select.to_vec());
        let byte = changed
            .first_mut()
            .ok_or(InvariantReason::BytePreservation)?;
        *byte ^= 1;
        let altered = match view.request_message() {
            Some(request) => HandoverCapture::nfc_negotiated(&changed, request),
            None => HandoverCapture::nfc_static(&changed),
        }
        .map_err(|_| InvariantReason::BytePreservation)?;
        if view.bind_capture(&altered).err().map(ReaderError::reason)
            != Some(ErrorReason::Handover(HandoverErrorReason::CaptureMismatch))
        {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    Ok(())
}

/// Exercise raw synthetic handover bytes under every actual acquisition method.
///
/// The oracle checks exact original spans, independent capture-method selection,
/// changed capture rejection and common 2021/DIS representation. No local CBOR,
/// NDEF, key or authentication implementation is present.
///
/// # Errors
/// Returns fixed byte-preservation, capture, profile or rejection-domain reasons.
pub fn exercise_handover(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    for method in [
        ProximityHandoverMethod::Qr,
        ProximityHandoverMethod::NfcStatic,
        ProximityHandoverMethod::NfcNegotiated,
    ] {
        let legacy = ProximityHandover::parse::<MAX_FUZZ_INPUT_BYTES>(
            input,
            method,
            IsoEncodingProfile::Iso2021,
        );
        let draft = ProximityHandover::parse::<MAX_FUZZ_INPUT_BYTES>(
            input,
            method,
            IsoEncodingProfile::Edition2Draft,
        );
        if legacy.is_ok() != draft.is_ok() {
            return Err(InvariantReason::CanonicalEncoding.into());
        }
        for result in [legacy, draft] {
            match result {
                Ok(view) => check_view(&view, input, method)?,
                Err(error) => check_error(error)?,
            }
        }
    }
    Ok(())
}
