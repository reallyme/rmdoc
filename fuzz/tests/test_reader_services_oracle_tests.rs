// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained signed reader AIA and malicious input composition cases.
use mdoc_fuzz::{InvariantError, InvariantReason, exercise_reader_services};

#[test]
fn retained_reader_service_profile_seeds() -> Result<(), InvariantError> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/reader_services");
    for entry in std::fs::read_dir(directory).map_err(|_| InvariantReason::InvalidSchema)? {
        let entry = entry.map_err(|_| InvariantReason::InvalidSchema)?;
        let data = zeroize::Zeroizing::new(
            std::fs::read(entry.path()).map_err(|_| InvariantReason::InvalidSchema)?,
        );
        exercise_reader_services(&data)?;
    }
    Ok(())
}
