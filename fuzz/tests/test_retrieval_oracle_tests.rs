// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retrieval-specific retained replay and malformed model oracles.

use mdoc_fuzz::{InvariantError, exercise_retrieval_methods};
use thiserror::Error;
use zeroize::Zeroizing;
#[derive(Debug, Error)]
enum TestError {
    #[error("retained retrieval seed unavailable")]
    Seed,
    #[error("retrieval oracle invariant failed")]
    Invariant(#[from] InvariantError),
}
#[test]
fn every_retained_retrieval_seed_is_replayed_under_both_profiles() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/retrieval_methods");
    let mut count = 0_usize;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let entry = entry.map_err(|_| TestError::Seed)?;
        if !entry.file_type().map_err(|_| TestError::Seed)?.is_file() {
            return Err(TestError::Seed);
        }
        let input = Zeroizing::new(std::fs::read(entry.path()).map_err(|_| TestError::Seed)?);
        exercise_retrieval_methods(&input)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 32);
    Ok(())
}
#[test]
fn retrieval_oracle_replays_empty_missing_and_extreme_declarations() -> Result<(), InvariantError> {
    for input in [
        b"".as_slice(),
        b"\x80",
        b"\xa0",
        b"\x81\x83\x01",
        b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
    ] {
        exercise_retrieval_methods(input)?;
    }
    Ok(())
}
