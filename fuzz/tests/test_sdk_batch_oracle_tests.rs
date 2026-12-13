// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Retained generated command seeds check framing, bounds and guarded ownership.
use mdoc_fuzz::{InvariantError, exercise_sdk_batch};
#[test]
fn retained_sdk_seeds_include_valid_and_malformed_framing() -> Result<(), InvariantError> {
    assert!(exercise_sdk_batch(include_bytes!(
        "../../vectors/sdk_batch/request-aggregate-positive.binpb"
    ))?);
    assert!(exercise_sdk_batch(&[])?);
    for input in [
        b"\xff".as_slice(),
        b"\x40\x01".as_slice(),
        b"\x12\x02\x18\x01".as_slice(),
    ] {
        assert!(!exercise_sdk_batch(input)?);
    }
    Ok(())
}
