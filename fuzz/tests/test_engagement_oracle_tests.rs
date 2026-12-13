// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained engagement seeds and malicious QR/CBOR boundary oracles.

use mdoc_core::{IsoEncodingProfile, QrDeviceEngagement, ReaderError, UnverifiedDeviceEngagement};
use mdoc_fuzz::{InvariantError, exercise_device_engagement};
use thiserror::Error;
use zeroize::Zeroizing;
#[derive(Debug, Error)]
enum TestError {
    #[error("retained engagement seed unavailable")]
    Seed,
    #[error("engagement oracle invariant failed")]
    Invariant(#[from] InvariantError),
    #[error("synthetic engagement was rejected")]
    Engagement(#[from] ReaderError),
}
#[test]
fn every_retained_engagement_seed_replays_both_profiles_and_qr_ownership() -> Result<(), TestError>
{
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/device_engagement");
    let mut count = 0_usize;
    for entry in std::fs::read_dir(root).map_err(|_| TestError::Seed)? {
        let entry = entry.map_err(|_| TestError::Seed)?;
        if !entry.file_type().map_err(|_| TestError::Seed)?.is_file() {
            return Err(TestError::Seed);
        }
        let input = Zeroizing::new(std::fs::read(entry.path()).map_err(|_| TestError::Seed)?);
        exercise_device_engagement(&input)?;
        count = count.checked_add(1).ok_or(TestError::Seed)?;
    }
    assert_eq!(count, 38);
    Ok(())
}

#[test]
fn synthetic_public_key_engagement_is_accepted_in_both_qr_forms() -> Result<(), TestError> {
    const RAW: &[u8] = include_bytes!("../seeds/device_engagement/public-key-root");
    const URI: &[u8] = include_bytes!("../seeds/device_engagement/public-key-uri");
    const UPPERCASE_URI: &[u8] = include_bytes!("../seeds/device_engagement/public-key-upper-uri");
    // The oracle also accepts typed rejections. Require these fixtures to
    // reach the success path and preserve the same engagement in both forms.
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let engagement = UnverifiedDeviceEngagement::parse::<1024>(RAW, profile)?;
        assert_eq!(engagement.as_encoded(), RAW);
        for uri in [URI, UPPERCASE_URI] {
            let decoded = QrDeviceEngagement::decode(uri, profile)?;
            assert_eq!(decoded.as_encoded(), RAW);
        }
    }
    Ok(())
}

#[test]
fn engagement_oracle_checks_malformed_schemes_empty_roots_and_declared_extrema()
-> Result<(), InvariantError> {
    for input in [
        b"".as_slice(),
        b"mdoc:",
        b"MDOC:oA",
        b"mdoc:Zh",
        b"\xa0",
        b"\xa1\x00\x00",
        b"\xbb\xff\xff\xff\xff\xff\xff\xff\xff",
    ] {
        exercise_device_engagement(input)?;
    }
    Ok(())
}
