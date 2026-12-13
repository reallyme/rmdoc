// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Safe inference direction, missing disclosure and inconsistent age evidence.
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::IsoEncodingProfile;
use mdoc_mdl::{
    AgeAttestation, AgeConclusion as Conclusion, MdlError, MdlErrorReason as Reason,
    ParsedIsoAttribute, evaluate_age_attestations,
};
use support::{TestError, encoded};
#[test]
fn every_two_digit_threshold_has_safe_true_and_false_inference() -> Result<(), TestError> {
    for threshold in 0..=99u8 {
        let name = format!("age_over_{threshold:02}");
        for flag in [false, true] {
            let bytes = encoded(&ValueRef::Bool(flag))?;
            let attribute =
                ParsedIsoAttribute::parse(&name, bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
            let statement = AgeAttestation::from_attribute(&attribute)?;
            assert!(core::ptr::eq(statement.attribute(), &attribute));
            for requested in 0..=99u8 {
                let expected = if flag && threshold >= requested {
                    Conclusion::AtLeastRequested
                } else if !flag && threshold <= requested {
                    Conclusion::BelowRequested
                } else {
                    Conclusion::Undetermined
                };
                assert_eq!(
                    evaluate_age_attestations(requested, core::slice::from_ref(&statement))?,
                    expected
                );
            }
        }
    }
    assert_eq!(
        evaluate_age_attestations(18, &[])?,
        Conclusion::Undetermined
    );
    assert_eq!(
        evaluate_age_attestations(100, &[])
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidAgeThreshold)
    );
    Ok(())
}
#[test]
fn duplicate_and_impossible_age_intervals_are_not_silently_selected() -> Result<(), TestError> {
    let yes = encoded(&ValueRef::Bool(true))?;
    let no = encoded(&ValueRef::Bool(false))?;
    let older =
        ParsedIsoAttribute::parse("age_over_21", yes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let younger =
        ParsedIsoAttribute::parse("age_over_18", no.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let a = AgeAttestation::from_attribute(&older)?;
    let b = AgeAttestation::from_attribute(&younger)?;
    assert_eq!(
        evaluate_age_attestations(18, &[a, b])
            .err()
            .map(MdlError::reason),
        Some(Reason::ContradictoryAge)
    );
    let a = AgeAttestation::from_attribute(&older)?;
    let b = AgeAttestation::from_attribute(&older)?;
    assert_eq!(
        evaluate_age_attestations(18, &[a, b])
            .err()
            .map(MdlError::reason),
        Some(Reason::DuplicateAge)
    );
    let non_age = ParsedIsoAttribute::parse("height", b"\x18\xa0", IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        AgeAttestation::from_attribute(&non_age)
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidAgeThreshold)
    );
    Ok(())
}
