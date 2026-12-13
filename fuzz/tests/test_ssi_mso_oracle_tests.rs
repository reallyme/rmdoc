// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Permanent signed synthetic seed invariants, without external tooling.
use mdoc_fuzz::{InvariantError, InvariantReason, exercise_ssi_mso};
#[test]
fn retained_authenticated_mso_seeds() -> Result<(), InvariantError> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/ssi_mso");
    for entry in std::fs::read_dir(directory).map_err(|_| InvariantReason::InvalidSchema)? {
        let entry = entry.map_err(|_| InvariantReason::InvalidSchema)?;
        let input = zeroize::Zeroizing::new(
            std::fs::read(entry.path()).map_err(|_| InvariantReason::InvalidSchema)?,
        );
        exercise_ssi_mso(&input)?;
    }
    Ok(())
}
