// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Current reader credential path/status, role and actual key source.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_reader_credential;
fuzz_target!(|data: &[u8]| {
    assert!(exercise_reader_credential(data).is_ok());
});
