// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Generated SDK command framing, oneofs, bounded decode and cleanup.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_sdk_batch;
fuzz_target!(|data: &[u8]| {
    assert!(exercise_sdk_batch(data).is_ok());
});
