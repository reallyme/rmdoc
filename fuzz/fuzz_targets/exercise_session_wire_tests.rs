// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented proximity SessionData status, exact bytes and profile rules.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_session_wire;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_session_wire(data).is_ok());
});
