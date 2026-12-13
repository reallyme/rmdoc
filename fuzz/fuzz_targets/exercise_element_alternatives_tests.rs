// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented qualified alternatives, inherited intent and exact request context.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_element_alternatives;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_element_alternatives(data).is_ok());
});
