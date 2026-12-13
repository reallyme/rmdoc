// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented exact key policy and device-element coverage comparison.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_key_authorizations;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_key_authorizations(data).is_ok());
});
