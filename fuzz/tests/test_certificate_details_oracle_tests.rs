// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed reachability plus permanent malformed-input/owner invariants.
use mdoc_fuzz::{
    CertificateDetailsOracleOutcome as Outcome, InvariantError, InvariantReason,
    exercise_certificate_details,
};
use zeroize::Zeroizing;

fn fixture(seed: &[u8]) -> Result<&[u8], InvariantError> {
    seed.get(4..)
        .ok_or_else(|| InvariantReason::InvalidSchema.into())
}

#[test]
fn retained_signed_details_seeds_reach_both_receipts() -> Result<(), InvariantError> {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/certificate_details");
    let mut signer = false;
    let mut reader = false;
    for entry in std::fs::read_dir(directory).map_err(|_| InvariantReason::InvalidSchema)? {
        let entry = entry.map_err(|_| InvariantReason::InvalidSchema)?;
        let bytes = Zeroizing::new(
            std::fs::read(entry.path()).map_err(|_| InvariantReason::InvalidSchema)?,
        );
        match exercise_certificate_details(&bytes)? {
            Outcome::Signer => signer = true,
            Outcome::Reader => reader = true,
            Outcome::Rejected => {}
        }
    }
    assert!(signer && reader);
    Ok(())
}

#[test]
fn policy_status_and_original_fields_cannot_be_bypassed() -> Result<(), InvariantError> {
    let signer = fixture(include_bytes!(
        "../seeds/certificate_details/signer-good-0-0-0"
    ))?;
    let reader = fixture(include_bytes!(
        "../seeds/certificate_details/reader-good-0-0-0"
    ))?;
    for (selectors, der, expected) in [
        ([0, 0, 0, 0], signer, Outcome::Signer),
        ([1, 0, 0, 0], reader, Outcome::Reader),
        ([0, 1, 0, 0], signer, Outcome::Rejected),
        ([1, 2, 0, 0], reader, Outcome::Rejected),
        ([1, 0, 2, 0], reader, Outcome::Rejected),
        ([1, 0, 3, 0], reader, Outcome::Rejected),
        ([0, 0, 0, 1], signer, Outcome::Rejected),
        ([1, 0, 0, 1], reader, Outcome::Rejected),
        (
            [0, 0, 0, 0],
            fixture(include_bytes!(
                "../seeds/certificate_details/signer-utf8-country-0-0-0"
            ))?,
            Outcome::Rejected,
        ),
        (
            [0, 0, 0, 0],
            fixture(include_bytes!(
                "../seeds/certificate_details/signer-reasons-zero-0-0-0"
            ))?,
            Outcome::Rejected,
        ),
        (
            [1, 0, 0, 0],
            fixture(include_bytes!(
                "../seeds/certificate_details/reader-no-ian-0-0-0"
            ))?,
            Outcome::Rejected,
        ),
        (
            [1, 0, 1, 0],
            fixture(include_bytes!(
                "../seeds/certificate_details/reader-no-ian-0-0-0"
            ))?,
            Outcome::Reader,
        ),
    ] {
        let mut bytes = Zeroizing::new(selectors.to_vec());
        bytes.extend_from_slice(der);
        assert_eq!(exercise_certificate_details(&bytes)?, expected);
    }
    Ok(())
}

#[test]
fn truncated_corrupted_and_oversized_details_never_create_receipts() -> Result<(), InvariantError> {
    let source = fixture(include_bytes!(
        "../seeds/certificate_details/reader-good-0-0-0"
    ))?;
    for length in [
        0,
        1,
        2,
        5,
        50,
        source
            .len()
            .checked_sub(1)
            .ok_or(InvariantReason::InvalidSchema)?,
    ] {
        let mut bytes = Zeroizing::new(vec![1, 0, 0, 0]);
        bytes.extend_from_slice(source.get(..length).ok_or(InvariantReason::InvalidSchema)?);
        assert_eq!(exercise_certificate_details(&bytes)?, Outcome::Rejected);
    }
    let mut corrupt = Zeroizing::new(vec![1, 0, 0, 0]);
    corrupt.extend_from_slice(source);
    let last = corrupt.last_mut().ok_or(InvariantReason::InvalidSchema)?;
    *last ^= 1;
    assert_eq!(exercise_certificate_details(&corrupt)?, Outcome::Rejected);
    assert_eq!(
        exercise_certificate_details(&vec![0; 4097])?,
        Outcome::Rejected
    );
    Ok(())
}
