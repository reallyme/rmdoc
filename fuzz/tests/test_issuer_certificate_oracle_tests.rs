// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Synthetic signature/path/subject proofs and immutable retained mutations.
use mdoc_fuzz::{
    InvariantError, InvariantReason, IssuerCertificateOracleOutcome as Outcome,
    exercise_issuer_certificate,
};
use mdoc_mdl::IssuerSubjectClaimStatus as Status;

#[test]
fn retained_issuer_certificate_seeds() -> Result<(), InvariantError> {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/issuer_certificate");
    for entry in std::fs::read_dir(directory).map_err(|_| InvariantReason::InvalidSchema)? {
        let entry = entry.map_err(|_| InvariantReason::InvalidSchema)?;
        let data = zeroize::Zeroizing::new(
            std::fs::read(entry.path()).map_err(|_| InvariantReason::InvalidSchema)?,
        );
        exercise_issuer_certificate(&data)?;
    }
    Ok(())
}

#[test]
fn actual_positive_and_absent_claims_reach_the_subject_receipt() -> Result<(), InvariantError> {
    for (bytes, country, jurisdiction) in [
        (
            include_bytes!("../seeds/issuer_certificate/good-000").as_slice(),
            Status::Matched,
            Status::Matched,
        ),
        (
            include_bytes!("../seeds/issuer_certificate/neither-000").as_slice(),
            Status::NotDisclosed,
            Status::NotDisclosed,
        ),
        (
            include_bytes!("../seeds/issuer_certificate/no-state-000").as_slice(),
            Status::Matched,
            Status::CountryPrefixOnly,
        ),
    ] {
        assert_eq!(
            exercise_issuer_certificate(bytes)?,
            Outcome::Bound {
                country,
                jurisdiction
            }
        );
    }
    Ok(())
}

#[test]
fn scope_status_wrong_subject_and_unauthenticated_device_values_never_bind()
-> Result<(), InvariantError> {
    for bytes in [
        include_bytes!("../seeds/issuer_certificate/good-100").as_slice(),
        include_bytes!("../seeds/issuer_certificate/good-200").as_slice(),
        include_bytes!("../seeds/issuer_certificate/good-010").as_slice(),
        include_bytes!("../seeds/issuer_certificate/good-020").as_slice(),
        include_bytes!("../seeds/issuer_certificate/wrong-country-000").as_slice(),
        include_bytes!("../seeds/issuer_certificate/wrong-jurisdiction-000").as_slice(),
        include_bytes!("../seeds/issuer_certificate/device-jurisdiction-001").as_slice(),
        include_bytes!("../seeds/issuer_certificate/tampered-item-000").as_slice(),
        include_bytes!("../seeds/issuer_certificate/bad-signature-000").as_slice(),
    ] {
        assert_eq!(exercise_issuer_certificate(bytes)?, Outcome::Rejected);
    }
    Ok(())
}
