// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Permanent signed reader credential and malformed input invariants.
use mdoc_fuzz::{InvariantError, InvariantReason, exercise_reader_credential};
#[test]
fn retained_reader_credential_seeds() -> Result<(), InvariantError> {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/reader_credential");
    for entry in std::fs::read_dir(directory).map_err(|_| InvariantReason::InvalidSchema)? {
        let entry = entry.map_err(|_| InvariantReason::InvalidSchema)?;
        let data = zeroize::Zeroizing::new(
            std::fs::read(entry.path()).map_err(|_| InvariantReason::InvalidSchema)?,
        );
        exercise_reader_credential(&data)?;
    }
    Ok(())
}
