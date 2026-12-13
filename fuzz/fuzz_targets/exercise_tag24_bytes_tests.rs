// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented received tag-24 wrapper framing and byte-preservation target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_tag24_bytes;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_tag24_bytes(data).is_ok());
});
