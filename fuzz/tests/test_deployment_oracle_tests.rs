// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Provisioning mutation and framing regression oracle.
use mdoc_fuzz::{InvariantError, exercise_deployment};
#[test]
fn generated_seed_and_each_single_bit_mutation_have_deterministic_disposition()
-> Result<(), InvariantError> {
    let seed = include_bytes!("../../vectors/sdk_deployment/provisioning.binpb");
    assert!(exercise_deployment(seed)?);
    for index in 0..seed.len() {
        let mut input = seed.to_vec();
        for bit in 0..8 {
            input[index] = seed[index] ^ (1 << bit);
            exercise_deployment(&input)?;
        }
    }
    for bytes in [
        &b"\xff"[..],
        &b"\x32\xff\xff\xff\xff\x0f"[..],
        &b"\x32\x02\x0a\x7f"[..],
    ] {
        assert!(!exercise_deployment(bytes)?);
    }
    Ok(())
}
