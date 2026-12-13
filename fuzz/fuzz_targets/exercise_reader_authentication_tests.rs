// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact reader-authentication coverage over arbitrary protected transcript input.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_reader_authentication;
fuzz_target!(|data: &[u8]| {
    assert!(exercise_reader_authentication(data).is_ok());
});
