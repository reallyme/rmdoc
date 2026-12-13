// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason as Reason, MAX_FUZZ_INPUT_BYTES};
use buffa::Message;
use rmdoc_proto_codec::decode_batch_request_protobuf;
use zeroize::{Zeroize, Zeroizing};

/// Exercise the generated aggregate command decoder under shared memory/depth
/// bounds. Successful canonical encoding must preserve the complete generated
/// message, including oneof presence and unknown enum values. Semantic admission
/// remains the reader operation's separate preflight; decoding is not acceptance.
/// # Errors
/// Return fixed deterministic-rejection, framing, ownership or cleanup invariants.
pub fn exercise_sdk_batch(input: &[u8]) -> Result<bool, InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(false);
    }
    let mut command = match decode_batch_request_protobuf(input) {
        Ok(command) => command,
        Err(error) => {
            if decode_batch_request_protobuf(input)
                .err()
                .map(|e| e.reason())
                != Some(error.reason())
            {
                return Err(Reason::RejectionReason.into());
            }
            return Ok(false);
        }
    };
    let size = usize::try_from(
        command
            .try_encoded_len()
            .map_err(|_| Reason::InvalidSchema)?,
    )
    .map_err(|_| Reason::ByteLimit)?;
    let ceiling = input
        .len()
        .checked_mul(2)
        .and_then(|value| value.checked_add(16))
        .ok_or(Reason::ByteLimit)?;
    if size > ceiling {
        return Err(Reason::ByteLimit.into());
    }
    let mut encoded = Zeroizing::new(Vec::new());
    encoded
        .try_reserve_exact(size)
        .map_err(|_| Reason::ProviderFailure)?;
    command
        .try_encode(&mut *encoded)
        .map_err(|_| Reason::BytePreservation)?;
    let roundtrip =
        decode_batch_request_protobuf(&encoded).map_err(|_| Reason::BytePreservation)?;
    if command != roundtrip {
        return Err(Reason::BytePreservation.into());
    }
    command.zeroize();
    if command.selection.is_set()
        || command.acceptance.is_set()
        || !command.associations.is_empty()
        || !command.routes.is_empty()
    {
        return Err(Reason::Cleanup.into());
    }
    Ok(true)
}
