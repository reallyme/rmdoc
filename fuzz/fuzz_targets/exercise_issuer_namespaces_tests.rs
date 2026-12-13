// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented exact issuer-namespace membership and unambiguous item lookup.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_issuer_namespaces;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_issuer_namespaces(data).is_ok());
});
