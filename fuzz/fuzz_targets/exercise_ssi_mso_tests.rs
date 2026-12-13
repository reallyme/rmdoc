// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact authenticated MSO ownership, raw bytes and content source selection.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_ssi_mso;
fuzz_target!(|data: &[u8]| {
    assert!(exercise_ssi_mso(data).is_ok());
});
