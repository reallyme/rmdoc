// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Instrumented exact mDL age-target and disclosed-witness binding target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mdoc_fuzz::exercise_mdl_age_binding;

fuzz_target!(|data: &[u8]| {
    assert!(exercise_mdl_age_binding(data).is_ok());
});
