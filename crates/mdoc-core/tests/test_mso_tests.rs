// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact MSO envelope and same-envelope digest association regressions.

#[path = "support/create_mso.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, MsoDigestAlgorithm, MsoErrorReason, MsoField, ReaderError,
    UnverifiedMso, UnverifiedMsoTimestamp, UnverifiedMsoValidityInfo, ValueDigestsErrorReason,
    WireErrorReason,
};
use static_assertions::assert_not_impl_any;
use support::{TestError, mso, wrap};

assert_not_impl_any!(UnverifiedMso<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(UnverifiedMsoTimestamp<'static>:Clone,Copy,core::fmt::Display,PartialOrd,Ord);
assert_not_impl_any!(UnverifiedMsoValidityInfo<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn all_algorithms_derive_fingerprint_policy_from_the_same_received_envelope()
-> Result<(), TestError> {
    for algorithm in [
        MsoDigestAlgorithm::Sha256,
        MsoDigestAlgorithm::Sha384,
        MsoDigestAlgorithm::Sha512,
    ] {
        let digest = vec![0x55; algorithm.output_bytes()];
        let input = mso("1.77", algorithm.identifier(), &digest, "doc", None, None)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let view = UnverifiedMso::parse::<4096>(input.as_bytes(), profile)?;
            assert_eq!(view.value_digests().algorithm(), algorithm);
            assert_eq!(view.version().as_str(), "1.77");
            assert_eq!(view.document_type().as_str(), "doc");
            assert_eq!(view.as_encoded().as_ptr(), input.as_bytes().as_ptr());
            for span in [
                view.as_payload(),
                view.value_digests().as_encoded(),
                view.device_key_info().as_encoded(),
                view.document_type().as_str().as_bytes(),
                view.validity_info().as_encoded(),
                view.validity_info().signed().as_encoded(),
                view.validity_info().signed().unvalidated_text().as_bytes(),
            ] {
                assert!(
                    input
                        .as_bytes()
                        .windows(span.len())
                        .any(|w| core::ptr::eq(w, span))
                );
            }
            assert!(view.unverified_status_cbor().is_none());
            assert_eq!(view.encoding_profile(), profile);
            assert_eq!(format!("{view:?}"), "UnverifiedMso(REDACTED)");
        }
    }
    Ok(())
}

#[test]
fn digest_selector_cannot_be_substituted_for_fingerprint_length() -> Result<(), TestError> {
    let input = mso("1.0", "SHA-512", &[0; 32], "doc", None, None)?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ValueDigests(
            ValueDigestsErrorReason::InvalidDigestLength
        ))
    );
    let unknown = mso("1.0", "sha-256", &[0; 32], "doc", None, None)?;
    assert_eq!(
        failure(unknown.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::ValueDigests(
            ValueDigestsErrorReason::UnsupportedAlgorithm
        ))
    );
    Ok(())
}

#[test]
fn every_mandatory_field_has_a_fixed_missing_reason() -> Result<(), TestError> {
    for (name, field) in [
        ("version", MsoField::Version),
        ("digestAlgorithm", MsoField::DigestAlgorithm),
        ("valueDigests", MsoField::ValueDigests),
        ("deviceKeyInfo", MsoField::DeviceKeyInfo),
        ("docType", MsoField::DocType),
        ("validityInfo", MsoField::ValidityInfo),
    ] {
        let input = mso("1.0", "SHA-256", &[0; 32], "doc", Some(name), None)?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(ErrorReason::Mso(MsoErrorReason::MissingField(field)))
        );
    }
    Ok(())
}

#[test]
fn known_fields_reject_wrong_types_without_echoing_values() -> Result<(), TestError> {
    for (name, reason) in [
        ("version", MsoErrorReason::ExpectedText(MsoField::Version)),
        (
            "digestAlgorithm",
            MsoErrorReason::ExpectedText(MsoField::DigestAlgorithm),
        ),
        ("docType", MsoErrorReason::ExpectedText(MsoField::DocType)),
        (
            "validityInfo",
            MsoErrorReason::ExpectedMap(MsoField::ValidityInfo),
        ),
    ] {
        let input = mso(
            "1.0",
            "SHA-256",
            &[0; 32],
            "doc",
            Some(name),
            Some(MapEntry::new(ValueRef::Text(name), ValueRef::Null)),
        )?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(ErrorReason::Mso(reason))
        );
    }
    Ok(())
}

#[test]
fn draft_rfu_and_status_are_retained_without_status_or_authentication_claims()
-> Result<(), TestError> {
    for extra in [
        MapEntry::new(ValueRef::Text("future"), ValueRef::Bool(false)),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Map(&[])),
    ] {
        let input = mso("1.0", "SHA-256", &[0; 32], "doc", None, Some(extra))?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(ErrorReason::Mso(MsoErrorReason::UnexpectedField(
                MsoField::MobileSecurityObject
            )))
        );
        let view =
            UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Edition2Draft)?;
        assert_eq!(view.as_encoded(), input.as_bytes());
    }
    let invalid = mso(
        "1.0",
        "SHA-256",
        &[0; 32],
        "doc",
        None,
        Some(MapEntry::new(ValueRef::Text("status"), ValueRef::Null)),
    )?;
    assert_eq!(
        failure(invalid.as_bytes(), IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Mso(MsoErrorReason::ExpectedMap(
            MsoField::Status
        )))
    );
    Ok(())
}

#[test]
fn exact_wrapper_headers_follow_distinct_profiles() -> Result<(), TestError> {
    let input = mso("1.0", "SHA-256", &[0; 32], "doc", None, None)?;
    let mut wide = vec![0xd9, 0, 24];
    wide.extend_from_slice(&input.as_bytes()[2..]);
    assert_eq!(
        UnverifiedMso::parse::<4096>(&wide, IsoEncodingProfile::Iso2021)?.as_encoded(),
        wide
    );
    assert_eq!(
        failure(&wide, IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    let not_map = wrap(b"\x80")?;
    assert_eq!(
        failure(not_map.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::Mso(MsoErrorReason::ExpectedMap(
            MsoField::MobileSecurityObject
        )))
    );
    Ok(())
}
fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    UnverifiedMso::parse::<262144>(input, profile)
        .err()
        .map(ReaderError::reason)
}
