// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained synthetic seeds exercise permanent semantic oracles without tooling.
use mdoc_fuzz::{InvariantError, exercise_request_information};
#[test]
fn retained_request_information_seeds() -> Result<(), InvariantError> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/request_information");
    for entry in std::fs::read_dir(path).map_err(|_| mdoc_fuzz::InvariantReason::InvalidSchema)? {
        let entry = entry.map_err(|_| mdoc_fuzz::InvariantReason::InvalidSchema)?;
        let input = zeroize::Zeroizing::new(
            std::fs::read(entry.path()).map_err(|_| mdoc_fuzz::InvariantReason::InvalidSchema)?,
        );
        exercise_request_information(&input)?;
    }
    Ok(())
}
