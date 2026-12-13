// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained synthetic certificate trust programs run without private source trees.
use mdoc_fuzz::exercise_issuer_trust;
use thiserror::Error;
#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic issuer trust seed unavailable")]
    Seed,
    #[error("synthetic issuer trust invariant failed")]
    Invariant(#[from] mdoc_fuzz::InvariantError),
}
#[test]
fn every_retained_issuer_trust_program_preserves_typed_path_and_status_context()
-> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/issuer_trust");
    let mut count = 0u32;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let path = entry.map_err(|_| TestError::Seed)?.path();
        let bytes = zeroize::Zeroizing::new(std::fs::read(path).map_err(|_| TestError::Seed)?);
        exercise_issuer_trust(&bytes)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 123);
    Ok(())
}
