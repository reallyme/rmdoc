// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Atomic request authentication through actual scoped document owners.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_authenticated_coverage;
fuzz_target!(|data: &[u8]| {
    assert!(exercise_authenticated_coverage(data).is_ok());
});
