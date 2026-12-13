// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented received issuer-item ownership and distinct encoding profiles.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_issuer_items;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_issuer_items(data).is_ok());
});
