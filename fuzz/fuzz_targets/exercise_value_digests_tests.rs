// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented exact MSO digest-map shape, algorithm length and lookup.

#![no_main]
use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_value_digests;
fuzz_target!(|data: &[u8]| {
    assert!(exercise_value_digests(data).is_ok());
});
