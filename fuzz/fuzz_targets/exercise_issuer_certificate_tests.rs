// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual issuer subject and exact disclosure composition fuzz entry point.
#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    assert!(mdoc_fuzz::exercise_issuer_certificate(data).is_ok());
});
