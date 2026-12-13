// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented request metadata, exact Ext and full integer purpose target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_request_information;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_request_information(data).is_ok());
});
