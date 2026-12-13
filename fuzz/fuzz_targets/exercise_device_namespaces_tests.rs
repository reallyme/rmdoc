// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented received device-namespace ownership, shape and qualified lookup.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_device_namespaces;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_device_namespaces(data).is_ok());
});
