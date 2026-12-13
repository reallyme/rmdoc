// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented indexed disclosure and ordered complete-alternative coverage target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_disclosure_match;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_disclosure_match(data).is_ok());
});
