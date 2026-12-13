// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent SHA-2 known answers and exact-input integrity composition.

#[path = "support/create_fixtures.rs"]
mod fixtures;
use fixtures::{TestError, catalog, issuer, item};
use hex_literal::hex;
use mdoc_core::{IsoEncodingProfile, IssuerNameSpaces, MsoDigestAlgorithm, ValueDigests};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_verifier::{
    IssuerDigestIntegrity, VerificationError, VerificationErrorReason, verify_issuer_digests,
};
use static_assertions::assert_not_impl_any;

assert_not_impl_any!(IssuerDigestIntegrity<'static>:Clone,Copy,core::fmt::Display);

// Complete literal item wrappers evaluated independently with standard-library
// hashlib. Expected values are never produced by the provider being tested.
const A256: [u8; 32] = hex!("6a992eb67a54383ac47047163bdf91c1f0d814d21ac820e748b09850a904ef57");
const A384: [u8; 48] = hex!(
    "9ad391e85fa8c0634f7adeb366ccc1ac5434718810c2244a8393fcc2d10861b4d61fe53fb210a68d3d53214fb4163711"
);
const A512: [u8; 64] = hex!(
    "a211d57f105238237ded2c3ec684a52ff08373d50b22b8ff0cdce2e2c369e26d1280a67db5e2399feb453dfc9411c2c1ed6fe8d4c4849b79471693413c8fad65"
);
const B256: [u8; 32] = hex!("d3c8a910511d71d13fd1d2e6d9625ce62b05775cc7393236039b7b14ee9c4637");
const B384: [u8; 48] = hex!(
    "075161be9d26e3b1f9c5696e70cc9e67c24000c85581573d07a2ce4d06e17b5f9ddc9caedfc3ff876ea1a57f90e4cda6"
);
const B512: [u8; 64] = hex!(
    "10b863536d67208d6f8ffca7a7fdd670f493a7c8801b5d62b2b749b6eab00ed669aab7d6e0180c62db97de6da818db8d9c4be1b7d0df3337fb60d270b795cb7a"
);
const WIDE: [u8; 32] = hex!("c3d6b7dd3c0197f6043207baa9390d4e684a7616d013ecfe19311edc44d98c9f");
const PAYLOAD_ONLY: [u8; 32] =
    hex!("c7a544fbbd45472cf60a8b0c7a6b6bd973248f7a1cb8685b5fce0b448c62999e");
const CASES: [(MsoDigestAlgorithm, &[u8], &[u8]); 3] = [
    (MsoDigestAlgorithm::Sha256, &A256, &B256),
    (MsoDigestAlgorithm::Sha384, &A384, &B384),
    (MsoDigestAlgorithm::Sha512, &A512, &B512),
];

#[test]
fn all_algorithms_match_independent_full_wrapper_answers_with_selective_disclosure()
-> Result<(), TestError> {
    let a = item(0, true)?;
    let b = item(0, false)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        for (algorithm, first, second) in CASES {
            let digests = catalog(&[
                ("a", &[(0, first), (7, second)]),
                ("b", &[(0, second)]),
                ("unused", &[(8, first)]),
            ])?;
            let received = issuer(&[("a", &[a.as_bytes()]), ("b", &[b.as_bytes()])])?;
            let map = ValueDigests::parse::<4096>(digests.as_bytes(), algorithm, profile)?;
            let items = IssuerNameSpaces::parse::<4096>(received.as_bytes(), profile)?;
            let evidence = verify_issuer_digests(&ReallyMeCrypto, &map, Some(&items))?;
            assert_eq!(evidence.matched_item_count(), 2);
            assert!(core::ptr::eq(evidence.value_digests(), &map));
            assert!(
                evidence
                    .issuer_namespaces()
                    .is_some_and(|view| core::ptr::eq(view, &items))
            );
            assert_eq!(
                evidence.value_digests().as_encoded().as_ptr(),
                digests.as_bytes().as_ptr()
            );
            assert_eq!(format!("{evidence:?}"), "IssuerDigestIntegrity(REDACTED)");
        }
    }
    Ok(())
}

#[test]
fn namespace_and_id_binding_prevent_cross_namespace_digest_fallback() -> Result<(), TestError> {
    let a = item(0, true)?;
    let received = issuer(&[("a", &[a.as_bytes()])])?;
    let items = IssuerNameSpaces::parse::<4096>(received.as_bytes(), IsoEncodingProfile::Iso2021)?;
    for (groups, reason) in [
        (
            &[("b", &[(0, &A256[..])][..])][..],
            VerificationErrorReason::MissingNamespace,
        ),
        (
            &[("a", &[(7, &A256[..])][..]), ("b", &[(0, &A256[..])][..])][..],
            VerificationErrorReason::MissingDigestId,
        ),
        (
            &[("a", &[(0, &B256[..])][..])][..],
            VerificationErrorReason::DigestMismatch,
        ),
    ] {
        let input = catalog(groups)?;
        let map = ValueDigests::parse::<4096>(
            input.as_bytes(),
            MsoDigestAlgorithm::Sha256,
            IsoEncodingProfile::Iso2021,
        )?;
        assert_eq!(
            verify_issuer_digests(&ReallyMeCrypto, &map, Some(&items))
                .err()
                .map(VerificationError::reason),
            Some(reason)
        );
    }
    Ok(())
}

#[test]
fn wider_original_wrapper_is_hashed_without_normalizing_it() -> Result<(), TestError> {
    let a = item(0, true)?;
    let mut wide = vec![0xd9, 0, 24];
    wide.extend_from_slice(&a.as_bytes()[2..]);
    let received = issuer(&[("a", &[&wide])])?;
    let items = IssuerNameSpaces::parse::<4096>(received.as_bytes(), IsoEncodingProfile::Iso2021)?;
    for (expected, valid) in [
        (&WIDE[..], true),
        (&A256[..], false),
        (&PAYLOAD_ONLY[..], false),
    ] {
        let input = catalog(&[("a", &[(0, expected)])])?;
        let map = ValueDigests::parse::<4096>(
            input.as_bytes(),
            MsoDigestAlgorithm::Sha256,
            IsoEncodingProfile::Iso2021,
        )?;
        let result = verify_issuer_digests(&ReallyMeCrypto, &map, Some(&items));
        if valid {
            assert_eq!(result?.matched_item_count(), 1);
        } else {
            assert_eq!(
                result.err().map(VerificationError::reason),
                Some(VerificationErrorReason::DigestMismatch)
            );
        }
    }
    Ok(())
}

#[test]
fn later_modified_item_cannot_produce_a_partial_success_receipt() -> Result<(), TestError> {
    let a = item(0, true)?;
    let b = item(0, false)?;
    let received = issuer(&[("a", &[a.as_bytes()]), ("b", &[b.as_bytes()])])?;
    let input = catalog(&[("a", &[(0, &A256)]), ("b", &[(0, &A256)])])?;
    let map = ValueDigests::parse::<4096>(
        input.as_bytes(),
        MsoDigestAlgorithm::Sha256,
        IsoEncodingProfile::Iso2021,
    )?;
    let items = IssuerNameSpaces::parse::<4096>(received.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        verify_issuer_digests(&ReallyMeCrypto, &map, Some(&items))
            .err()
            .map(VerificationError::reason),
        Some(VerificationErrorReason::DigestMismatch)
    );
    Ok(())
}

#[test]
fn same_mso_context_feeds_the_existing_exact_item_integrity_operation() -> Result<(), TestError> {
    use codec_cbor::general::{
        LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode, frame_exact,
    };
    use mdoc_core::{DocumentType, ProtocolVersion, UnverifiedMso, match_mso_document_context};

    let expected_digests = catalog(&[("a", &[(0, &A256)])])?;
    let digests = frame_exact(
        expected_digests.as_bytes(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let start = ValueRef::Text("2026-01-01T00:00:00Z");
    let end = ValueRef::Text("2027-01-01T00:00:00Z");
    let dates = [
        MapEntry::new(ValueRef::Text("signed"), ValueRef::Tag(0, &start)),
        MapEntry::new(ValueRef::Text("validFrom"), ValueRef::Tag(0, &start)),
        MapEntry::new(ValueRef::Text("validUntil"), ValueRef::Tag(0, &end)),
    ];
    let key = [MapEntry::new(
        ValueRef::Text("deviceKey"),
        ValueRef::Map(&[]),
    )];
    let fields = [
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.77")),
        MapEntry::new(ValueRef::Text("digestAlgorithm"), ValueRef::Text("SHA-256")),
        MapEntry::new(ValueRef::Text("valueDigests"), ValueRef::Received(&digests)),
        MapEntry::new(ValueRef::Text("deviceKeyInfo"), ValueRef::Map(&key)),
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text("doc")),
        MapEntry::new(ValueRef::Text("validityInfo"), ValueRef::Map(&dates)),
    ];
    let body = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    let bytes = ValueRef::Bytes(body.as_bytes());
    let input = encode(
        &ValueRef::Tag(24, &bytes),
        Profile::preferred(),
        Limits::default(),
    )?;
    let mso = UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let expected = DocumentType::new("doc")?;
    let context = match_mso_document_context(&mso, &expected, ProtocolVersion::parse("1.0")?)?;
    let item = item(0, true)?;
    let received = issuer(&[("a", &[item.as_bytes()])])?;
    let items = IssuerNameSpaces::parse::<4096>(received.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let integrity =
        verify_issuer_digests(&ReallyMeCrypto, context.mso().value_digests(), Some(&items))?;
    assert_eq!(integrity.matched_item_count(), 1);
    assert!(core::ptr::eq(
        integrity.value_digests(),
        mso.value_digests()
    ));
    // This exercises composition only. The key/time fields and MSO signature
    // have not been verified, so no authenticated-document result is produced.
    Ok(())
}
