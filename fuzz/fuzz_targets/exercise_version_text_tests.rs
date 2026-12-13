// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented borrowed-version and major-comparison boundary target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_version_text;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_version_text(data).is_ok());
});
