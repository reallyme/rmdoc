// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local count, identifier and exact encoded-size digest-map boundaries.

#[path = "support/create_value_digests.rs"]
mod support;

use mdoc_core::{
    ErrorReason, IsoEncodingProfile, MAX_VALUE_DIGESTS_ENCODED_BYTES, MsoDigestAlgorithm,
    ReaderError, ValueDigests, ValueDigestsErrorReason,
};
use support::{TestError, failure, map};

#[test]
fn exact_and_over_namespace_and_namespace_digest_counts_are_bounded() -> Result<(), TestError> {
    let names: Vec<_> = (0..33).map(|n| format!("n-{n}")).collect();
    let single = [(0, &[0; 32][..])];
    for count in [32, 33] {
        let groups: Vec<_> = names
            .iter()
            .take(count)
            .map(|n| (n.as_str(), &single[..]))
            .collect();
        let input = map(&groups)?;
        assert_eq!(
            failure(
                input.as_bytes(),
                MsoDigestAlgorithm::Sha256,
                IsoEncodingProfile::Iso2021
            ),
            if count == 32 {
                None
            } else {
                Some(ErrorReason::ValueDigests(
                    ValueDigestsErrorReason::TooManyNamespaces,
                ))
            }
        );
    }
    let entries: Vec<_> = (0..65_u64).map(|id| (id, &[0; 32][..])).collect();
    for count in [64, 65] {
        let input = map(&[("n", &entries[..count])])?;
        assert_eq!(
            failure(
                input.as_bytes(),
                MsoDigestAlgorithm::Sha256,
                IsoEncodingProfile::Iso2021
            ),
            if count == 64 {
                None
            } else {
                Some(ErrorReason::ValueDigests(
                    ValueDigestsErrorReason::TooManyDigests,
                ))
            }
        );
    }
    Ok(())
}

#[test]
fn exact_aggregate_count_keeps_extra_undisclosed_entries_and_rejects_over_budget()
-> Result<(), TestError> {
    let entries: Vec<_> = (0..64_u64).map(|id| (id, &[0; 32][..])).collect();
    let mut groups = vec![
        ("a", &entries[..]),
        ("b", &entries[..]),
        ("c", &entries[..]),
        ("d", &entries[..]),
    ];
    let input = map(&groups)?;
    assert_eq!(
        ValueDigests::parse::<65536>(
            input.as_bytes(),
            MsoDigestAlgorithm::Sha256,
            IsoEncodingProfile::Iso2021
        )?
        .digest_count(),
        256
    );
    groups.push(("e", &entries[..1]));
    let input = map(&groups)?;
    assert_eq!(
        failure(
            input.as_bytes(),
            MsoDigestAlgorithm::Sha256,
            IsoEncodingProfile::Iso2021
        ),
        Some(ErrorReason::ValueDigests(
            ValueDigestsErrorReason::TooManyTotalDigests
        ))
    );
    Ok(())
}

#[test]
fn namespace_byte_cap_and_caller_lowered_input_ceiling_are_exact() -> Result<(), TestError> {
    for length in [255, 256] {
        let name = "n".repeat(length);
        let input = map(&[(&name, &[(0, &[0; 32])])])?;
        assert_eq!(
            failure(
                input.as_bytes(),
                MsoDigestAlgorithm::Sha256,
                IsoEncodingProfile::Iso2021
            ),
            if length == 255 {
                None
            } else {
                Some(ErrorReason::IdentifierTooLong)
            }
        );
    }
    let input = map(&[("n", &[(0, &[0; 32])])])?;
    const EXACT: usize = 39;
    const LOWER: usize = 38;
    assert_eq!(input.as_bytes().len(), EXACT);
    ValueDigests::parse::<EXACT>(
        input.as_bytes(),
        MsoDigestAlgorithm::Sha256,
        IsoEncodingProfile::Iso2021,
    )?;
    assert_eq!(
        ValueDigests::parse::<LOWER>(
            input.as_bytes(),
            MsoDigestAlgorithm::Sha256,
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let extra = MAX_VALUE_DIGESTS_ENCODED_BYTES
        .checked_add(1)
        .ok_or(ReaderError::new(ErrorReason::LengthOverflow))?;
    assert_eq!(
        failure(
            &vec![0; extra],
            MsoDigestAlgorithm::Sha256,
            IsoEncodingProfile::Iso2021
        ),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
