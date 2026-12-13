// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained typed mDL interpretation oracles.
use mdoc_fuzz::{InvariantError, exercise_mdl_policy};
use thiserror::Error;
use zeroize::Zeroizing;
#[derive(Debug, Error)]
enum TestError {
    #[error("retained mDL seed unavailable")]
    Seed,
    #[error("mDL oracle invariant failed")]
    Invariant(#[from] InvariantError),
}
#[test]
fn every_retained_policy_seed_exercises_authentication_and_regional_rules() -> Result<(), TestError>
{
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/mdl_policy");
    let mut count = 0usize;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let entry = entry.map_err(|_| TestError::Seed)?;
        if !entry.file_type().map_err(|_| TestError::Seed)?.is_file() {
            return Err(TestError::Seed);
        }
        let bytes = Zeroizing::new(std::fs::read(entry.path()).map_err(|_| TestError::Seed)?);
        exercise_mdl_policy(&bytes)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 236);
    Ok(())
}
