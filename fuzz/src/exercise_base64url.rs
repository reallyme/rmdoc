// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_base64url::bytes_to_base64url;
use mdoc_core::{ErrorReason, decode_base64url};
use zeroize::Zeroizing;

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES, MAX_OWNED_BYTES};

/// Exercise arbitrary encoded input and canonical encoding of synthetic payloads.
///
/// # Errors
/// Returns a fixed reason when bytes, bounds, or canonical form differ.
pub fn exercise_base64url(data: &[u8]) -> Result<(), InvariantError> {
    if data.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    match decode_base64url::<MAX_OWNED_BYTES>(data) {
        Ok(decoded) => {
            if decoded.len() > MAX_OWNED_BYTES {
                return Err(InvariantReason::ByteLimit.into());
            }
            // An independent encoding operation must reproduce accepted text
            // exactly; padding or nonzero unused bits cannot be normalized away.
            let encoded = Zeroizing::new(bytes_to_base64url(decoded.as_slice()));
            if encoded.as_bytes() != data {
                return Err(InvariantReason::CanonicalEncoding.into());
            }
        }
        Err(error) => match error.reason() {
            ErrorReason::InputTooLarge
            | ErrorReason::InvalidBase64Url
            | ErrorReason::AllocationFailed => {}
            _ => return Err(InvariantReason::ProviderFailure.into()),
        },
    }
    let payload_length = data.len().min(MAX_OWNED_BYTES);
    let payload = data
        .get(..payload_length)
        .ok_or(InvariantReason::InvalidSchema)?;
    let encoded = Zeroizing::new(bytes_to_base64url(payload));
    let decoded = decode_base64url::<MAX_OWNED_BYTES>(encoded.as_bytes())
        .map_err(|_| InvariantReason::CanonicalEncoding)?;
    if decoded.as_slice() != payload {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}
