// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented batch association and selected use-case coverage target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_request_coverage;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_request_coverage(data).is_ok());
});
