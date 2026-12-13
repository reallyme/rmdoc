// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained exact authentication-input oracles.
use mdoc_fuzz::{InvariantError, exercise_device_authentication};
use thiserror::Error;
use zeroize::Zeroizing;
#[derive(Debug, Error)]
enum TestError {
    #[error("retained authentication-input seed unavailable")]
    Seed,
    #[error("authentication-input oracle invariant failed")]
    Invariant(#[from] InvariantError),
}
#[test]
fn retained_payload_inputs_preserve_exact_sources_and_both_encoding_targets()
-> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/device_authentication");
    let mut count = 0usize;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let entry = entry.map_err(|_| TestError::Seed)?;
        if !entry.file_type().map_err(|_| TestError::Seed)?.is_file() {
            return Err(TestError::Seed);
        }
        let bytes = Zeroizing::new(std::fs::read(entry.path()).map_err(|_| TestError::Seed)?);
        exercise_device_authentication(&bytes)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 24);
    Ok(())
}
