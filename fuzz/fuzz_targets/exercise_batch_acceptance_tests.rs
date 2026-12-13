// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Actual authenticated age-adjusted batch acceptance.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_batch_acceptance;
fuzz_target!(|data: &[u8]| {
    assert!(exercise_batch_acceptance(data).is_ok());
});
