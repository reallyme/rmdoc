// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AAMVA 1.6 scalar ranges, indicator absence and exact legacy/v2 identities.
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_mdl::{
    AamvaAttribute, AamvaAttributeValue, MdlError, MdlErrorReason as Reason, ParsedAamvaAttribute,
};
use support::{TestError, encoded};
#[test]
fn every_presence_indicator_requires_uint_one_without_boolean_coercion() -> Result<(), TestError> {
    for name in [
        "organ_donor",
        "veteran",
        "EDL_credential.v2",
        "CDL_indicator",
        "CDL_non_domiciled",
        "CDL_non_domiciled.v2",
        "DHS_temporary_lawful_status",
    ] {
        let bytes = encoded(&ValueRef::Unsigned(1))?;
        let attr = ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)?;
        let AamvaAttributeValue::Unsigned(value) = attr.value() else {
            return Err(TestError::Missing);
        };
        assert_eq!(value.value()?, 1);
        for number in [0, 2, u64::MAX] {
            let bytes = encoded(&ValueRef::Unsigned(number))?;
            assert_eq!(
                ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                    .err()
                    .map(MdlError::reason),
                Some(Reason::InvalidCode)
            );
        }
        for value in [ValueRef::Bool(true), ValueRef::Null] {
            let bytes = encoded(&value)?;
            assert_eq!(
                ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                    .err()
                    .map(MdlError::reason),
                Some(Reason::IncorrectType)
            );
        }
    }
    Ok(())
}
#[test]
fn edl_versions_sex_meanings_and_weight_ranges_stay_distinct() -> Result<(), TestError> {
    let two = encoded(&ValueRef::Unsigned(2))?;
    assert_eq!(
        ParsedAamvaAttribute::parse("EDL_credential", two.as_bytes(), Profile::Iso2021)?.field(),
        AamvaAttribute::EdlCredential
    );
    assert_eq!(
        ParsedAamvaAttribute::parse("EDL_credential.v2", two.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidCode)
    );
    for number in [1, 2, 9] {
        let bytes = encoded(&ValueRef::Unsigned(number))?;
        assert!(ParsedAamvaAttribute::parse("sex", bytes.as_bytes(), Profile::Iso2021).is_ok());
    }
    let zero = encoded(&ValueRef::Unsigned(0))?;
    assert_eq!(
        ParsedAamvaAttribute::parse("sex", zero.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidCode)
    );
    for number in 0..=9 {
        let bytes = encoded(&ValueRef::Unsigned(number))?;
        assert!(
            ParsedAamvaAttribute::parse("weight_range", bytes.as_bytes(), Profile::Iso2021).is_ok()
        );
    }
    let ten = encoded(&ValueRef::Unsigned(10))?;
    assert_eq!(
        ParsedAamvaAttribute::parse("weight_range", ten.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidCode)
    );
    Ok(())
}
#[test]
fn closed_text_choices_and_case_sensitive_field_names_are_enforced() -> Result<(), TestError> {
    for (name, choices) in [
        (
            "name_suffix",
            [
                "JR", "SR", "1ST", "I", "2ND", "II", "3RD", "III", "4TH", "IV", "5TH", "V", "6TH",
                "VI", "7TH", "VII", "8TH", "VIII", "9TH", "IX",
            ]
            .as_slice(),
        ),
        ("aka_suffix", ["JR", "IX"].as_slice()),
        ("family_name_truncation", ["T", "N", "U"].as_slice()),
        ("given_name_truncation", ["T", "N", "U"].as_slice()),
        ("first_name_truncation", ["T", "N", "U"].as_slice()),
        ("middle_names_truncation", ["T", "N", "U"].as_slice()),
        ("DHS_compliance", ["F", "N"].as_slice()),
    ] {
        for text in choices {
            let bytes = encoded(&ValueRef::Text(text))?;
            assert!(
                ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Edition2Draft).is_ok()
            );
        }
        let bytes = encoded(&ValueRef::Text("invalid"))?;
        assert_eq!(
            ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                .err()
                .map(MdlError::reason),
            Some(Reason::InvalidCode)
        );
    }
    assert_eq!(AamvaAttribute::from_identifier("dhs_compliance"), None);
    assert_eq!(
        AamvaAttribute::from_identifier("resident_county"),
        Some(AamvaAttribute::ResidentCounty)
    );
    assert_eq!(
        AamvaAttribute::from_identifier("resident_county.v2"),
        Some(AamvaAttribute::ResidentCountyV2)
    );
    Ok(())
}
#[test]
fn aliases_county_dates_and_opaque_program_text_preserve_their_contracts() -> Result<(), TestError>
{
    for name in [
        "aka_family_name.v2",
        "aka_given_name.v2",
        "first_name",
        "middle_names",
    ] {
        let text = "é".repeat(150);
        let bytes = encoded(&ValueRef::Text(&text))?;
        let attr = ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)?;
        assert_eq!(attr.as_encoded().as_ptr(), bytes.as_bytes().as_ptr());
        let text = "A".repeat(151);
        let bytes = encoded(&ValueRef::Text(&text))?;
        assert_eq!(
            ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                .err()
                .map(MdlError::reason),
            Some(Reason::InvalidText)
        );
    }
    for name in ["resident_county", "resident_county.v2"] {
        for text in ["001", "999"] {
            let bytes = encoded(&ValueRef::Text(text))?;
            assert!(ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021).is_ok());
        }
        for text in ["1", "1000", "00A"] {
            let bytes = encoded(&ValueRef::Text(text))?;
            assert_eq!(
                ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                    .err()
                    .map(MdlError::reason),
                Some(Reason::InvalidCode)
            );
        }
    }
    let bytes = support::date("2030-01-01", 1004)?;
    assert!(
        ParsedAamvaAttribute::parse(
            "hazmat_endorsement_expiration_date",
            bytes.as_bytes(),
            Profile::Iso2021
        )
        .is_ok()
    );
    let bytes = support::date("2030-01-01T00:00:00Z", 0)?;
    assert_eq!(
        ParsedAamvaAttribute::parse(
            "hazmat_endorsement_expiration_date",
            bytes.as_bytes(),
            Profile::Iso2021
        )
        .err()
        .map(MdlError::reason),
        Some(Reason::InvalidDate)
    );
    for name in ["DHS_compliance_text", "race_ethnicity"] {
        let bytes = encoded(&ValueRef::Text("synthetic program-defined text"))?;
        let attr = ParsedAamvaAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)?;
        assert_eq!(format!("{attr:?}"), "ParsedAamvaAttribute(REDACTED)");
    }
    Ok(())
}
