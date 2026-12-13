// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained stateful reader cipher oracles.
use mdoc_fuzz::{InvariantError, exercise_reader_cipher};
use thiserror::Error;
use zeroize::Zeroizing;
#[derive(Debug, Error)]
enum TestError {
    #[error("retained reader cipher seed unavailable")]
    Seed,
    #[error("reader cipher oracle invariant failed")]
    Invariant(#[from] InvariantError),
}
#[test]
fn every_retained_program_preserves_reader_cipher_lifecycle() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/reader_cipher");
    let mut count = 0usize;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let entry = entry.map_err(|_| TestError::Seed)?;
        if !entry.file_type().map_err(|_| TestError::Seed)?.is_file() {
            return Err(TestError::Seed);
        }
        let bytes = Zeroizing::new(std::fs::read(entry.path()).map_err(|_| TestError::Seed)?);
        exercise_reader_cipher(&bytes)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 24);
    Ok(())
}
