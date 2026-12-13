// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented document-request index binding and draft profile/version target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_request_plan;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_request_plan(data).is_ok());
});
