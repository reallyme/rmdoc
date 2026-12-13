// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{ErrorReason, ReaderError, Tag24Bytes, Tag24ErrorReason};

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES, MAX_OWNED_BYTES};

/// Exercise exact received-wrapper and opaque payload spans under a local cap.
///
/// The oracle derives preferred header length from the actual returned payload,
/// independently of the parser's argument-width classification. It does not
/// interpret embedded CBOR or treat a framed value as a verified document.
///
/// # Errors
/// Returns fixed preservation, bound, header-profile or rejection-domain failures.
pub fn exercise_tag24_bytes(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    match Tag24Bytes::parse::<MAX_OWNED_BYTES>(input) {
        Ok(value) => {
            if input.len() > MAX_OWNED_BYTES {
                return Err(InvariantReason::ByteLimit.into());
            }
            let payload = value.as_payload();
            let offset = input
                .len()
                .checked_sub(payload.len())
                .ok_or(InvariantReason::BytePreservation)?;
            let original = input
                .get(offset..)
                .ok_or(InvariantReason::BytePreservation)?;
            if value.as_encoded() != input
                || value.as_encoded().as_ptr() != input.as_ptr()
                || payload != original
                || payload.as_ptr() != original.as_ptr()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            let minimal_length_header: usize = match payload.len() {
                0..=23 => 1,
                24..=255 => 2,
                256..=65_535 => 3,
                _ => 5, // Input work cap is below the 64-bit length threshold.
            };
            let minimal_wrapper_header = minimal_length_header
                .checked_add(2)
                .ok_or(InvariantReason::InvalidSchema)?;
            let preferred = input.starts_with(&[0xd8, 24]) && offset == minimal_wrapper_header;
            let expected = if preferred {
                None
            } else {
                Some(ErrorReason::Tag24(Tag24ErrorReason::NonPreferredHeader))
            };
            if value
                .require_preferred_headers()
                .err()
                .map(ReaderError::reason)
                != expected
            {
                return Err(InvariantReason::CanonicalEncoding.into());
            }
        }
        Err(error) => {
            if input.len() > MAX_OWNED_BYTES {
                if error.reason() != ErrorReason::InputTooLarge {
                    return Err(InvariantReason::RejectionReason.into());
                }
            } else if !matches!(
                error.reason(),
                ErrorReason::LengthOverflow
                    | ErrorReason::Tag24(
                        Tag24ErrorReason::UnexpectedTag
                            | Tag24ErrorReason::ExpectedByteString
                            | Tag24ErrorReason::Truncated
                            | Tag24ErrorReason::IndefiniteLength
                            | Tag24ErrorReason::ReservedArgument
                            | Tag24ErrorReason::InvalidHeader
                            | Tag24ErrorReason::TrailingData
                    )
            ) {
                return Err(InvariantReason::RejectionReason.into());
            }
        }
    }
    Ok(())
}
