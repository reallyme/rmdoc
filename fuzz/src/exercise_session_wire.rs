// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    ErrorReason, IsoEncodingProfile, ReaderError, SessionData, SessionStatusKind,
    SessionWireErrorReason, WireErrorReason,
};

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

fn check(
    result: &Result<SessionData<'_>, ReaderError>,
    input: &[u8],
) -> Result<(), InvariantError> {
    match result {
        Ok(view) => {
            if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
                return Err(InvariantReason::BytePreservation.into());
            }
            if let Some(data) = view.encrypted_data() {
                check_original_span(input, data)?;
            }
            if let Some(status) = view.status() {
                let expected = match status.code() {
                    10 => SessionStatusKind::SessionEncryptionError,
                    11 => SessionStatusKind::CborDecodingError,
                    20 => SessionStatusKind::SessionTermination,
                    _ => SessionStatusKind::Unrecognized,
                };
                if status.kind() != expected
                    || (matches!(status.code(), 10 | 11) && view.encrypted_data().is_some())
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
            }
        }
        Err(error) => match error.reason() {
            ErrorReason::Wire(WireErrorReason::ProviderContract) => {
                return Err(InvariantReason::ProviderFailure.into());
            }
            ErrorReason::Wire(_)
            | ErrorReason::SessionWire(_)
            | ErrorReason::InputTooLarge
            | ErrorReason::AllocationFailed
            | ErrorReason::LengthOverflow => {}
            _ => return Err(InvariantReason::RejectionReason.into()),
        },
    }
    Ok(())
}

/// Exercise raw synthetic proximity SessionData and its distinct encoding profiles.
///
/// The oracle checks status/data exclusion, original spans, full-width status
/// classification and profile relationships. It performs no local CBOR decoding,
/// decryption, counter transition, transport operation or application decision.
///
/// # Errors
/// Returns fixed byte-preservation, profile or rejection-domain invariant reasons.
pub fn exercise_session_wire(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let legacy = SessionData::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Iso2021);
    let draft =
        SessionData::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Edition2Draft);
    check(&legacy, input)?;
    check(&draft, input)?;
    if legacy.is_ok()
        && draft
            .as_ref()
            .err()
            .is_some_and(|error| error.reason() != ErrorReason::Wire(WireErrorReason::EncodingRule))
    {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    if draft.is_ok()
        && legacy.as_ref().err().is_some_and(|error| {
            error.reason() != ErrorReason::SessionWire(SessionWireErrorReason::UnexpectedField)
        })
    {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    Ok(())
}
