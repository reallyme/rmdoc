// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained session setup and transcript byte-association oracles.

use mdoc_fuzz::{InvariantError, exercise_session_setup};
use thiserror::Error;
use zeroize::Zeroizing;
#[derive(Debug, Error)]
enum TestError {
    #[error("retained session seed unavailable")]
    Seed,
    #[error("session oracle invariant failed")]
    Invariant(#[from] InvariantError),
}
#[test]
fn every_retained_session_seed_exercises_both_profiles_and_proximity_methods()
-> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/session_setup");
    let mut count = 0_usize;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let entry = entry.map_err(|_| TestError::Seed)?;
        if !entry.file_type().map_err(|_| TestError::Seed)?.is_file() {
            return Err(TestError::Seed);
        }
        let bytes = Zeroizing::new(std::fs::read(entry.path()).map_err(|_| TestError::Seed)?);
        exercise_session_setup(&bytes)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 31);
    Ok(())
}
#[test]
fn malformed_shapes_unsupported_nulls_and_length_declarations_are_replayed()
-> Result<(), InvariantError> {
    for input in [
        b"".as_slice(),
        b"\xa0",
        b"\x80",
        b"\x83\xf6\xf6\xf6",
        b"\xd8\x18\x41\x80",
        b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
    ] {
        exercise_session_setup(input)?;
    }
    Ok(())
}
