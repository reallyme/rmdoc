// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained real synthetic signer certificates and malformed/scope/status cases.
use mdoc_fuzz::{InvariantError, InvariantReason, exercise_document_signer_fields};

#[test]
fn retained_document_signer_field_seeds() -> Result<(), InvariantError> {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/document_signer_fields");
    for entry in std::fs::read_dir(directory).map_err(|_| InvariantReason::InvalidSchema)? {
        let entry = entry.map_err(|_| InvariantReason::InvalidSchema)?;
        let data = zeroize::Zeroizing::new(
            std::fs::read(entry.path()).map_err(|_| InvariantReason::InvalidSchema)?,
        );
        exercise_document_signer_fields(&data)?;
    }
    Ok(())
}
