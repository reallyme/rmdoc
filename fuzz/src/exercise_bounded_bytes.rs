// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{ErrorReason, ReaderError, SensitiveBytes};
use zeroize::Zeroize;

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES, MAX_OWNED_BYTES};

const RANGE_COMPONENT_BYTES: usize = 8;
const RANGE_HEADER_BYTES: usize = 16;

/// Exercise protected ownership, bounded ranges, and explicit cleanup.
///
/// The first two big-endian u64 values describe offset/length. Remaining bytes
/// are the payload. Short input also exercises an empty payload and zero range.
///
/// # Errors
/// Returns a fixed reason when a tested invariant fails, never the input.
pub fn exercise_bounded_bytes(data: &[u8]) -> Result<(), InvariantError> {
    if data.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let (offset, length, payload) = match data.split_at_checked(RANGE_HEADER_BYTES) {
        Some((header, payload)) => {
            let (offset, length) = header.split_at(RANGE_COMPONENT_BYTES);
            (
                decode_range_component(offset)?,
                decode_range_component(length)?,
                payload,
            )
        }
        None => (0, 0, data),
    };
    let mut owner = match SensitiveBytes::<MAX_OWNED_BYTES>::copy_from_slice(payload) {
        Ok(value) => value,
        Err(error) if payload.len() > MAX_OWNED_BYTES => {
            return require_reason(error, ErrorReason::InputTooLarge);
        }
        Err(error) if error.reason() == ErrorReason::AllocationFailed => return Ok(()),
        Err(_) => return Err(InvariantReason::ProviderFailure.into()),
    };
    if owner.len() > MAX_OWNED_BYTES {
        return Err(InvariantReason::ByteLimit.into());
    }
    if owner.as_slice() != payload {
        return Err(InvariantReason::BytePreservation.into());
    }
    check_range(&owner, payload, offset, length)?;
    check_range(&owner, payload, usize::MAX, 1)?;
    check_range(&owner, payload, payload.len(), 0)?;

    let address = owner.as_slice().as_ptr();
    let transferred = owner.into_zeroizing();
    if transferred.as_ptr() != address || transferred.as_slice() != payload {
        return Err(InvariantReason::AllocationHandoff.into());
    }
    owner = SensitiveBytes::from_zeroizing(transferred)
        .map_err(|_| InvariantReason::AllocationHandoff)?;
    if owner.as_slice().as_ptr() != address {
        return Err(InvariantReason::AllocationHandoff.into());
    }
    owner.zeroize();
    if !owner.is_empty() {
        return Err(InvariantReason::Cleanup.into());
    }
    Ok(())
}

fn decode_range_component(encoded: &[u8]) -> Result<usize, InvariantError> {
    let encoded = <[u8; RANGE_COMPONENT_BYTES]>::try_from(encoded)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    // On a narrower host an unrepresentable u64 remains an invalid local range.
    Ok(match usize::try_from(u64::from_be_bytes(encoded)) {
        Ok(value) => value,
        Err(_) => usize::MAX,
    })
}

fn check_range(
    owner: &SensitiveBytes<MAX_OWNED_BYTES>,
    original: &[u8],
    offset: usize,
    length: usize,
) -> Result<(), InvariantError> {
    let actual = owner.range(offset, length);
    let expected = offset
        .checked_add(length)
        .and_then(|end| original.get(offset..end));
    match (expected, actual) {
        (Some(expected), Ok(actual)) if expected == actual => Ok(()),
        (None, Err(error)) => require_reason(
            error,
            if offset.checked_add(length).is_none() {
                ErrorReason::LengthOverflow
            } else {
                ErrorReason::InvalidByteRange
            },
        ),
        _ => Err(InvariantReason::BytePreservation.into()),
    }
}

fn require_reason(error: ReaderError, expected: ErrorReason) -> Result<(), InvariantError> {
    if error.reason() == expected {
        Ok(())
    } else {
        Err(InvariantReason::RejectionReason.into())
    }
}
