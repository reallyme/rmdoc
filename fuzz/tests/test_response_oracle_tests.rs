// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response boundary oracle cases kept separate from the foundation test module.

use mdoc_fuzz::{InvariantError, exercise_device_response};
#[test]
fn response_oracle_replays_empty_normal_error_and_unsupported_boundaries()
-> Result<(), InvariantError> {
    for input in [
        b"".as_slice(),
        b"\xa0",
        b"\xa2\x67version\x631.0\x66status\x00",
        b"\xa2\x67version\x631.0\x66status\x0a",
        b"\xa1\x69documents\x80",
    ] {
        exercise_device_response(input)?;
    }
    Ok(())
}
