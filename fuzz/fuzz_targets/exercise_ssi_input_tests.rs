// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Received document to shared SSI format-input preparation fuzz target.

#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &[u8]| {
    assert!(mdoc_fuzz::exercise_ssi_input(input).is_ok());
});
