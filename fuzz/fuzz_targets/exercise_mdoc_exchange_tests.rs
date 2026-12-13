// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated unverified document response and native cleanup delivery fuzz target.
#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &[u8]| {
    assert!(mdoc_fuzz::exercise_mdoc_exchange(input).is_ok());
});
