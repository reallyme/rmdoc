// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Permanent actual-source authentication seeds.
use mdoc_fuzz::{InvariantError, InvariantReason, exercise_authenticated_coverage};
#[test]
fn retained_authentication_seeds_include_real_successes_and_rejections()
-> Result<(), InvariantError> {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/authenticated_coverage");
    let mut successes = 0usize;
    let mut rejections = 0usize;
    let mut incomplete_successes = 0usize;
    let mut incomplete_rejections = 0usize;
    for entry in std::fs::read_dir(directory).map_err(|_| InvariantReason::InvalidSchema)? {
        let entry = entry.map_err(|_| InvariantReason::InvalidSchema)?;
        let input = zeroize::Zeroizing::new(
            std::fs::read(entry.path()).map_err(|_| InvariantReason::InvalidSchema)?,
        );
        let incomplete = input.first().is_some_and(|flags| flags & 128 != 0);
        if exercise_authenticated_coverage(&input)? {
            successes += 1;
            incomplete_successes += usize::from(incomplete);
        } else {
            rejections += 1;
            incomplete_rejections += usize::from(incomplete);
        }
    }
    assert!(successes > 0);
    assert!(rejections > 0);
    assert!(incomplete_successes > 0);
    assert!(incomplete_rejections > 0);
    Ok(())
}
