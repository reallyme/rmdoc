// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented disclosure-selection counts, uniqueness, intent and borrow target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_request_selection;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_request_selection(data).is_ok());
});
