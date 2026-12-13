// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Retained signed rollover, status, corruption and truncation invariants.
use mdoc_fuzz::{InvariantError, InvariantReason, exercise_iaca_link};
use zeroize::Zeroizing;

#[test]
fn retained_signed_link_seeds_reach_both_name_profiles() -> Result<(), InvariantError> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/iaca_link");
    let mut reached = [false; 2];
    for entry in std::fs::read_dir(path).map_err(|_| InvariantReason::InvalidSchema)? {
        let bytes = Zeroizing::new(
            std::fs::read(entry.map_err(|_| InvariantReason::InvalidSchema)?.path())
                .map_err(|_| InvariantReason::InvalidSchema)?,
        );
        if exercise_iaca_link(&bytes)? {
            let root = usize::from(
                bytes
                    .first()
                    .copied()
                    .ok_or(InvariantReason::InvalidSchema)?
                    % 2,
            );
            *reached
                .get_mut(root)
                .ok_or(InvariantReason::InvalidSchema)? = true;
        }
    }
    assert_eq!(reached, [true, true]);
    Ok(())
}

#[test]
fn damaged_truncated_wrong_root_and_revoked_links_produce_no_receipt() -> Result<(), InvariantError>
{
    let seed = include_bytes!("../seeds/iaca_link/changed-good-0-0");
    assert!(exercise_iaca_link(seed)?);
    for length in [
        0,
        1,
        2,
        3,
        8,
        50,
        seed.len()
            .checked_sub(1)
            .ok_or(InvariantReason::InvalidSchema)?,
    ] {
        assert!(!exercise_iaca_link(
            seed.get(..length).ok_or(InvariantReason::InvalidSchema)?
        )?);
    }
    for index in [
        0,
        2,
        seed.len()
            .checked_sub(1)
            .ok_or(InvariantReason::InvalidSchema)?,
    ] {
        let mut bytes = Zeroizing::new(seed.to_vec());
        *bytes.get_mut(index).ok_or(InvariantReason::InvalidSchema)? ^= 1;
        assert!(!exercise_iaca_link(&bytes)?);
    }
    assert!(!exercise_iaca_link(&[0; 4097])?);
    Ok(())
}
