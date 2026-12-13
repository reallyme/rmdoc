// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact MSO algorithm selectors, digest-map bounds and qualified lookups.

#[path = "support/create_value_digests.rs"]
mod support;

use codec_cbor::general::{Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, MsoDigestAlgorithm, MsoDigestEntries, MsoDigestEntry,
    MsoDigestNamespace, MsoDigestNamespaces, Namespace, ReaderError, SensitiveBytes, ValueDigests,
    ValueDigestsErrorReason, WireErrorReason,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::{TestError, failure, map};

assert_not_impl_any!(ValueDigests<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(MsoDigestNamespace<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(MsoDigestEntry<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(MsoDigestEntries<'static>:Clone,Copy,core::fmt::Debug);
assert_not_impl_any!(MsoDigestNamespaces<'static>:Clone,Copy,core::fmt::Debug);
assert_impl_all!(MsoDigestEntry<'static>:zeroize::ZeroizeOnDrop);

const GOLDEN: &[u8] = b"\xa1\x61n\xa1\x00\x58\x20\
    \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
    \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const PROFILES: [IsoEncodingProfile; 2] = [
    IsoEncodingProfile::Iso2021,
    IsoEncodingProfile::Edition2Draft,
];

#[test]
fn exact_wire_algorithm_identifiers_never_normalize_or_fall_back() -> Result<(), ReaderError> {
    for (name, algorithm, length) in [
        ("SHA-256", MsoDigestAlgorithm::Sha256, 32),
        ("SHA-384", MsoDigestAlgorithm::Sha384, 48),
        ("SHA-512", MsoDigestAlgorithm::Sha512, 64),
    ] {
        assert_eq!(MsoDigestAlgorithm::from_identifier(name)?, algorithm);
        assert_eq!(algorithm.identifier(), name);
        assert_eq!(algorithm.output_bytes(), length);
    }
    for name in [
        "",
        "sha-256",
        "SHA256",
        "SHA-256 ",
        " SHA-256",
        "SHA-1",
        "SHA3-256",
        "SHA-512/256",
    ] {
        assert_eq!(
            MsoDigestAlgorithm::from_identifier(name)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::ValueDigests(
                ValueDigestsErrorReason::UnsupportedAlgorithm
            ))
        );
    }
    Ok(())
}

#[test]
fn independent_known_map_retains_all_original_spans_and_zeroizing_ids() -> Result<(), TestError> {
    let owner = SensitiveBytes::<1024>::copy_from_slice(GOLDEN)?;
    for profile in PROFILES {
        let parsed = ValueDigests::parse::<{ GOLDEN.len() }>(
            owner.as_slice(),
            MsoDigestAlgorithm::Sha256,
            profile,
        )?;
        assert_eq!(parsed.as_encoded().as_ptr(), owner.as_slice().as_ptr());
        assert_eq!(parsed.namespace_count(), 1);
        assert_eq!(parsed.digest_count(), 1);
        assert_eq!(parsed.profile(), profile);
        assert_eq!(parsed.algorithm(), MsoDigestAlgorithm::Sha256);
        let name = Namespace::new("n")?;
        assert_eq!(name.as_borrowed().as_str().as_ptr(), name.as_str().as_ptr());
        let ns = parsed
            .find_namespace(&name.as_borrowed())?
            .ok_or(ValueDigestsErrorReason::EmptyNamespaces)?;
        assert_eq!(ns.name().as_str().as_ptr(), owner.as_slice()[2..].as_ptr());
        assert_eq!(
            ns.as_encoded_digests().as_ptr(),
            owner.as_slice()[3..].as_ptr()
        );
        let entry = ns
            .entries()?
            .next()
            .transpose()?
            .ok_or(ValueDigestsErrorReason::EmptyDigestMap)?;
        assert_eq!(entry.digest_id().value(), 0);
        assert_eq!(entry.digest_bytes(), [0; 32]);
        assert_eq!(
            entry.digest_bytes().as_ptr(),
            owner.as_slice()[7..].as_ptr()
        );
        assert_eq!(
            entry.as_encoded_digest().as_ptr(),
            owner.as_slice()[5..].as_ptr()
        );
        assert_eq!(
            ns.find_digest(entry.digest_id())?
                .ok_or(ValueDigestsErrorReason::EmptyDigestMap)?
                .digest_bytes()
                .as_ptr(),
            entry.digest_bytes().as_ptr()
        );
    }
    let input = map(&[("n", &[(0, &[0; 32])])])?;
    assert_eq!(input.as_bytes(), GOLDEN);
    Ok(())
}

#[test]
fn namespace_and_digest_id_identity_never_crosses_scopes_and_keeps_order() -> Result<(), TestError>
{
    let input = map(&[
        ("z", &[(9, &[0; 32]), (3, &[1; 32])]),
        ("a", &[(9, &[2; 32]), (7, &[3; 32])]),
    ])?;
    let parsed = ValueDigests::parse::<1024>(
        input.as_bytes(),
        MsoDigestAlgorithm::Sha256,
        IsoEncodingProfile::Iso2021,
    )?;
    let names: Result<Vec<_>, ReaderError> = parsed
        .namespaces()?
        .map(|ns| Ok(ns?.name().as_str()))
        .collect();
    assert_eq!(names?, ["z", "a"]);
    let z = parsed
        .find_namespace(&Namespace::new("z")?.as_borrowed())?
        .ok_or(ValueDigestsErrorReason::EmptyNamespaces)?;
    let a = parsed
        .find_namespace(&Namespace::new("a")?.as_borrowed())?
        .ok_or(ValueDigestsErrorReason::EmptyNamespaces)?;
    let ids: Result<Vec<_>, ReaderError> = z
        .entries()?
        .map(|entry| Ok(entry?.digest_id().value()))
        .collect();
    assert_eq!(ids?, [9, 3]);
    let common = a
        .entries()?
        .next()
        .transpose()?
        .ok_or(ValueDigestsErrorReason::EmptyDigestMap)?;
    assert_eq!(
        z.find_digest(common.digest_id())?
            .ok_or(ValueDigestsErrorReason::EmptyDigestMap)?
            .digest_bytes(),
        [0; 32]
    );
    let absent = a
        .entries()?
        .nth(1)
        .transpose()?
        .ok_or(ValueDigestsErrorReason::EmptyDigestMap)?;
    assert!(z.find_digest(absent.digest_id())?.is_none());
    assert!(
        parsed
            .find_namespace(&Namespace::new("Z")?.as_borrowed())?
            .is_none()
    );
    Ok(())
}

#[test]
fn all_algorithm_lengths_apply_to_every_fingerprint_including_unused_entries()
-> Result<(), TestError> {
    for algorithm in [
        MsoDigestAlgorithm::Sha256,
        MsoDigestAlgorithm::Sha384,
        MsoDigestAlgorithm::Sha512,
    ] {
        for length in [0, 31, 32, 33, 47, 48, 49, 63, 64, 65] {
            let bytes = vec![0; length];
            let input = map(&[("n", &[(0, &bytes)])])?;
            for profile in PROFILES {
                let expected = if length == algorithm.output_bytes() {
                    None
                } else {
                    Some(ErrorReason::ValueDigests(
                        ValueDigestsErrorReason::InvalidDigestLength,
                    ))
                };
                assert_eq!(failure(input.as_bytes(), algorithm, profile), expected);
            }
        }
    }
    let input = map(&[("n", &[(0, &[0; 32]), (1, &[0; 31])])])?;
    assert_eq!(
        failure(
            input.as_bytes(),
            MsoDigestAlgorithm::Sha256,
            IsoEncodingProfile::Iso2021
        ),
        Some(ErrorReason::ValueDigests(
            ValueDigestsErrorReason::InvalidDigestLength
        ))
    );
    Ok(())
}

#[test]
fn iso_id_range_is_checked_without_uint_truncation() -> Result<(), TestError> {
    for id in [0, 2_147_483_647, 2_147_483_648, u64::MAX] {
        let input = map(&[("n", &[(id, &[0; 32])])])?;
        let expected = if id < 2_147_483_648 {
            None
        } else {
            Some(ErrorReason::ValueDigests(
                ValueDigestsErrorReason::DigestIdOutOfRange,
            ))
        };
        for profile in PROFILES {
            assert_eq!(
                failure(input.as_bytes(), MsoDigestAlgorithm::Sha256, profile),
                expected
            );
        }
    }
    Ok(())
}

#[test]
fn malformed_map_shapes_keys_and_nonempty_rules_have_fixed_reasons() {
    for (input, reason) in [
        (b"\x80".as_slice(), ValueDigestsErrorReason::ExpectedMap),
        (b"\xa0".as_slice(), ValueDigestsErrorReason::EmptyNamespaces),
        (
            b"\xa1\x00\xa0".as_slice(),
            ValueDigestsErrorReason::ExpectedNamespaceText,
        ),
        (
            b"\xa1\x61n\x80".as_slice(),
            ValueDigestsErrorReason::ExpectedDigestMap,
        ),
        (
            b"\xa1\x61n\xa0".as_slice(),
            ValueDigestsErrorReason::EmptyDigestMap,
        ),
        (
            b"\xa1\x61n\xa1\x20\x40".as_slice(),
            ValueDigestsErrorReason::InvalidDigestId,
        ),
        (
            b"\xa1\x61n\xa1\x61x\x40".as_slice(),
            ValueDigestsErrorReason::InvalidDigestId,
        ),
        (
            b"\xa1\x61n\xa1\x00\x80".as_slice(),
            ValueDigestsErrorReason::InvalidDigestValue,
        ),
    ] {
        for profile in PROFILES {
            assert_eq!(
                failure(input, MsoDigestAlgorithm::Sha256, profile),
                Some(ErrorReason::ValueDigests(reason))
            );
        }
    }
}

#[test]
fn generic_duplicates_utf8_and_minimum_encoding_fail_before_lookup() -> Result<(), TestError> {
    let mut duplicate = b"\xa1\x61n\xa2".to_vec();
    duplicate.extend_from_slice(&GOLDEN[4..]);
    duplicate.extend_from_slice(&GOLDEN[4..]);
    let mut namespaces = b"\xa2".to_vec();
    namespaces.extend_from_slice(&GOLDEN[1..]);
    namespaces.extend_from_slice(&GOLDEN[1..]);
    for input in [&duplicate, &namespaces] {
        for profile in PROFILES {
            assert_eq!(
                failure(input, MsoDigestAlgorithm::Sha256, profile),
                Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
            );
        }
    }
    for (input, expected) in [
        (
            b"\xa1\x61\xff\xa0".as_slice(),
            ErrorReason::Wire(WireErrorReason::InvalidText),
        ),
        (
            b"\xb8\x00".as_slice(),
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            b"\xbf\xff".as_slice(),
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            b"\xa1".as_slice(),
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
    ] {
        for profile in PROFILES {
            assert_eq!(
                failure(input, MsoDigestAlgorithm::Sha256, profile),
                Some(expected)
            );
        }
    }
    Ok(())
}

#[test]
fn fingerprint_bytes_stay_opaque_and_diagnostics_are_redacted() -> Result<(), TestError> {
    let input = map(&[("private-sentinel", &[(0, &[0xff; 32])])])?;
    let parsed = ValueDigests::parse::<1024>(
        input.as_bytes(),
        MsoDigestAlgorithm::Sha256,
        IsoEncodingProfile::Iso2021,
    )?;
    let ns = parsed
        .namespaces()?
        .next()
        .transpose()?
        .ok_or(ValueDigestsErrorReason::EmptyNamespaces)?;
    let entry = ns
        .entries()?
        .next()
        .transpose()?
        .ok_or(ValueDigestsErrorReason::EmptyDigestMap)?;
    assert_eq!(format!("{parsed:?}"), "ValueDigests(REDACTED)");
    assert_eq!(format!("{ns:?}"), "MsoDigestNamespace(REDACTED)");
    assert_eq!(format!("{entry:?}"), "MsoDigestEntry(REDACTED)");
    assert_eq!(entry.digest_bytes(), [0xff; 32]);
    let fields = [MapEntry::new(ValueRef::Text(""), ValueRef::Map(&[]))];
    let input = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    assert_eq!(
        failure(
            input.as_bytes(),
            MsoDigestAlgorithm::Sha256,
            IsoEncodingProfile::Iso2021
        ),
        Some(ErrorReason::EmptyIdentifier)
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn arbitrary_fingerprints_and_valid_ids_keep_exact_qualified_identity(id in 0_u64..2_147_483_648,bytes in any::<[u8;32]>()) {
        let input=map(&[("n",&[(id,&bytes)])])?;
        let parsed=ValueDigests::parse::<1024>(input.as_bytes(),MsoDigestAlgorithm::Sha256,IsoEncodingProfile::Iso2021)?;
        let ns=parsed.namespaces()?.next().transpose()?.ok_or(ValueDigestsErrorReason::EmptyNamespaces)?;
        let entry=ns.entries()?.next().transpose()?.ok_or(ValueDigestsErrorReason::EmptyDigestMap)?;
        prop_assert_eq!(entry.digest_id().value(),id);prop_assert_eq!(entry.digest_bytes(),bytes);
        prop_assert_eq!(ns.find_digest(entry.digest_id())?.ok_or(ValueDigestsErrorReason::EmptyDigestMap)?.digest_bytes().as_ptr(),entry.digest_bytes().as_ptr());
    }
}
