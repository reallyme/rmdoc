// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_base64url::{Base64UrlError, MAX_BASE64URL_INPUT_LEN, base64url_bytes_to_bytes};
use zeroize::Zeroizing;

use crate::{ErrorReason, ReaderError, SensitiveBytes};

const ENCODED_QUANTUM_BYTES: usize = 4;
const DECODED_QUANTUM_BYTES: usize = 3;

/// Decode canonical, unpadded base64url into a bounded protected owner.
///
/// The alphabet is RFC 4648 section 5. This boundary chooses the unpadded form
/// and rejects nonzero unused bits (section 3.5); it does not parse a QR URI,
/// CBOR, or a DeviceEngagement. `MAX_BYTES` bounds decoded input length.
///
/// # Errors
/// Returns [`ErrorReason::InputTooLarge`] before decoding when the encoded or
/// decoded byte limit would be exceeded, [`ErrorReason::LengthOverflow`] for
/// unrepresentable lengths, or [`ErrorReason::InvalidBase64Url`] for bad input.
pub fn decode_base64url<const MAX_BYTES: usize>(
    input: &[u8],
) -> Result<SensitiveBytes<MAX_BYTES>, ReaderError> {
    if input.len() > MAX_BASE64URL_INPUT_LEN {
        return Err(ErrorReason::InputTooLarge.into());
    }
    let expected_length = decoded_length(input.len())?;
    if expected_length > MAX_BYTES {
        return Err(ErrorReason::InputTooLarge.into());
    }

    // Preflight before invoking the codec, whose temporary output allocation
    // depends on encoded length. Protect returned ownership immediately; the
    // codec itself clears partially decoded storage when validation fails.
    let decoded = base64url_bytes_to_bytes(input)
        .map(Zeroizing::new)
        .map_err(map_decode_error)?;
    if decoded.len() != expected_length {
        return Err(ErrorReason::InvalidBase64Url.into());
    }
    SensitiveBytes::from_zeroizing(decoded)
}

fn decoded_length(encoded_length: usize) -> Result<usize, ReaderError> {
    let tail_length = match encoded_length % ENCODED_QUANTUM_BYTES {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return Err(ErrorReason::InvalidBase64Url.into()),
    };
    (encoded_length / ENCODED_QUANTUM_BYTES)
        .checked_mul(DECODED_QUANTUM_BYTES)
        .and_then(|full_length| full_length.checked_add(tail_length))
        .ok_or_else(|| ReaderError::new(ErrorReason::LengthOverflow))
}

fn map_decode_error(error: Base64UrlError) -> ReaderError {
    let reason = match error {
        Base64UrlError::InputTooLarge => ErrorReason::InputTooLarge,
        Base64UrlError::Invalid => ErrorReason::InvalidBase64Url,
        _ => ErrorReason::InvalidBase64Url,
    };
    ReaderError::new(reason)
}
