// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    ErrorReason, IsoEncodingProfile, IssuerItemErrorReason, IssuerSignedItemBytes,
    MAX_IDENTIFIER_BYTES, MIN_ISSUER_RANDOM_BYTES, ReaderError, WireErrorReason,
};

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

fn validate_result(
    result: &Result<IssuerSignedItemBytes<'_>, ReaderError>,
    input: &[u8],
) -> Result<(), InvariantError> {
    match result {
        Ok(item) => {
            if item.as_encoded() != input
                || item.as_encoded().as_ptr() != input.as_ptr()
                || item.random().len() < MIN_ISSUER_RANDOM_BYTES
                || item.element_identifier().as_str().is_empty()
                || item.element_identifier().as_str().len() > MAX_IDENTIFIER_BYTES
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            for span in [
                item.as_payload(),
                item.random(),
                item.element_identifier().as_str().as_bytes(),
                item.element_value_cbor(),
            ] {
                check_original_span(input, span)?;
            }
        }
        Err(error) => match error.reason() {
            ErrorReason::Wire(WireErrorReason::ProviderContract) => {
                return Err(InvariantReason::ProviderFailure.into());
            }
            ErrorReason::Tag24(mdoc_core::Tag24ErrorReason::ProviderContract) => {
                return Err(InvariantReason::ProviderFailure.into());
            }
            ErrorReason::Wire(_)
            | ErrorReason::IssuerItem(_)
            | ErrorReason::Tag24(_)
            | ErrorReason::InputTooLarge
            | ErrorReason::EmptyIdentifier
            | ErrorReason::IdentifierTooLong
            | ErrorReason::AllocationFailed
            | ErrorReason::LengthOverflow => {}
            _ => return Err(InvariantReason::RejectionReason.into()),
        },
    }
    Ok(())
}

/// Exercise raw synthetic issuer-item bytes under both explicit ISO profiles.
///
/// The oracle checks original pointer ranges, observable lengths and independent
/// profile relationships: a 2021 item can fail draft only on encoding; a draft
/// item can fail 2021 only on its additional RFU fields. It performs no digest,
/// signature, trust or mDL semantic decision and includes no local CBOR parser.
///
/// # Errors
/// Returns fixed byte-preservation, profile or rejection-domain invariant reasons.
pub fn exercise_issuer_items(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let legacy =
        IssuerSignedItemBytes::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Iso2021);
    let draft = IssuerSignedItemBytes::parse::<MAX_FUZZ_INPUT_BYTES>(
        input,
        IsoEncodingProfile::Edition2Draft,
    );
    validate_result(&legacy, input)?;
    validate_result(&draft, input)?;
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
            error.reason() != ErrorReason::IssuerItem(IssuerItemErrorReason::UnexpectedField)
        })
    {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    Ok(())
}
