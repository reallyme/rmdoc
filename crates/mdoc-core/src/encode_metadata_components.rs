// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::encode_device_request::{encoding_error, request_component, reserved};
use crate::{ReaderError, RequestPlanProfile};
use codec_cbor::general::{EncodedCbor, LengthPolicy, Limits, ValueRef, frame_exact};

pub(crate) fn array(
    encoded: &[EncodedCbor],
    limits: Limits,
    profile: RequestPlanProfile,
) -> Result<EncodedCbor, ReaderError> {
    let mut frames = reserved(encoded.len())?;
    for item in encoded {
        frames.push(
            frame_exact(item.as_bytes(), limits, LengthPolicy::DefiniteOnly)
                .map_err(encoding_error)?,
        );
    }
    let mut values = reserved(frames.len())?;
    for frame in &frames {
        values.push(ValueRef::Received(frame));
    }
    request_component(&ValueRef::Array(&values), limits, profile)
}
