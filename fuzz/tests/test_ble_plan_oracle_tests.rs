// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained stateful BLE parameter oracles.
use mdoc_fuzz::{InvariantError, exercise_ble_plan};
use thiserror::Error;
use zeroize::Zeroizing;
#[derive(Debug, Error)]
enum TestError {
    #[error("retained BLE parameter seed unavailable")]
    Seed,
    #[error("BLE parameter oracle invariant failed")]
    Invariant(#[from] InvariantError),
}
#[test]
fn every_retained_program_preserves_ble_plan_lifecycle() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/ble_plan");
    let mut count = 0usize;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let entry = entry.map_err(|_| TestError::Seed)?;
        if !entry.file_type().map_err(|_| TestError::Seed)?.is_file() {
            return Err(TestError::Seed);
        }
        let bytes = Zeroizing::new(std::fs::read(entry.path()).map_err(|_| TestError::Seed)?);
        exercise_ble_plan(&bytes)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 64);
    Ok(())
}
