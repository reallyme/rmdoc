// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented proximity handover bytes, acquisition method and capture binding.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_handover;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_handover(data).is_ok());
});
