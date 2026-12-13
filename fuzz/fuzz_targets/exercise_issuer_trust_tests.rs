// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Raw synthetic certificate path, time and certificate-status boundary fuzzing.

#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &[u8]| {
    assert!(mdoc_fuzz::exercise_issuer_trust(input).is_ok());
});
