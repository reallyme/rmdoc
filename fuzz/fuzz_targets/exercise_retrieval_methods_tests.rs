// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact device retrieval method/options fuzz target.

#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &[u8]| {
    assert!(mdoc_fuzz::exercise_retrieval_methods(input).is_ok());
});
