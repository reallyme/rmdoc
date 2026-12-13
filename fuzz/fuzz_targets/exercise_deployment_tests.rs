// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded generated deployment provisioning mutation target.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    assert!(mdoc_fuzz::exercise_deployment(data).is_ok());
});
