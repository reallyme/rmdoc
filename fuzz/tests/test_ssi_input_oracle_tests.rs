// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained received-to-shared issuer format mapping oracles.

use mdoc_fuzz::{InvariantError, exercise_ssi_input};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
enum TestError {
    #[error("retained issuer input seed unavailable")]
    Seed,
    #[error("issuer input oracle invariant failed")]
    Invariant(#[from] InvariantError),
}
#[test]
fn every_retained_issuer_input_seed_exercises_both_profiles() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/ssi_input");
    let mut count = 0_usize;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let entry = entry.map_err(|_| TestError::Seed)?;
        if !entry.file_type().map_err(|_| TestError::Seed)?.is_file() {
            return Err(TestError::Seed);
        }
        let bytes = Zeroizing::new(std::fs::read(entry.path()).map_err(|_| TestError::Seed)?);
        exercise_ssi_input(&bytes)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 5);
    Ok(())
}
#[test]
fn malformed_and_oversized_declarations_are_replayed() -> Result<(), InvariantError> {
    for input in [
        b"".as_slice(),
        b"\xa0",
        b"\x80",
        b"\xa1\x69documents\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
        b"\xa1\x69documents\x81\xa0",
    ] {
        exercise_ssi_input(input)?;
    }
    Ok(())
}
