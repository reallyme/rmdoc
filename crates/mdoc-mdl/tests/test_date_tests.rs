// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Calendar validation and ISO full-date versus UTC timestamp rules.
mod support;
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_mdl::{
    IsoAttributeValue, MdlDateKind, MdlError, MdlErrorReason as Reason, ParsedIsoAttribute,
};
use support::{TestError, date};
#[test]
fn full_dates_validate_leap_years_and_remain_exact_borrowed_days() -> Result<(), TestError> {
    for text in ["2000-02-29", "2024-02-29", "2026-11-13", "9999-12-31"] {
        let bytes = date(text, 1004)?;
        let attr = ParsedIsoAttribute::parse("birth_date", bytes.as_bytes(), Profile::Iso2021)?;
        let IsoAttributeValue::Date(value) = attr.value() else {
            return Err(TestError::Missing);
        };
        assert_eq!(value.as_encoded(), bytes.as_bytes());
        assert_eq!(value.as_str(), text);
        assert_eq!(value.kind(), MdlDateKind::FullDate);
        assert_eq!(
            value.unix_seconds().err().map(MdlError::reason),
            Some(Reason::DateIsNotInstant)
        );
    }
    for text in [
        "1900-02-29",
        "2023-02-29",
        "2024-04-31",
        "2024-00-01",
        "2024-13-01",
        "2024-01-00",
        "2024-1-01",
        "2024-01-01Z",
    ] {
        let bytes = date(text, 1004)?;
        assert_eq!(
            ParsedIsoAttribute::parse("birth_date", bytes.as_bytes(), Profile::Edition2Draft)
                .err()
                .map(MdlError::reason),
            Some(Reason::InvalidDate)
        );
    }
    Ok(())
}
#[test]
fn timestamp_fields_apply_utc_whole_second_rules_and_date_only_permissions() -> Result<(), TestError>
{
    for name in ["issue_date", "expiry_date", "portrait_capture_date"] {
        let bytes = date("2023-11-14T22:13:20Z", 0)?;
        let attr = ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)?;
        let IsoAttributeValue::Date(value) = attr.value() else {
            return Err(TestError::Missing);
        };
        assert_eq!(*value.unix_seconds()?, 1_700_000_000);
        assert_eq!(value.calendar_text()?, "2023-11-14");
        for text in [
            "2023-11-14T22:13:20.1Z",
            "2023-11-14T22:13:20+00:00",
            "2023-11-14T22:13:20z",
            "2023-11-14T24:00:00Z",
        ] {
            let bytes = date(text, 0)?;
            assert_eq!(
                ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                    .err()
                    .map(MdlError::reason),
                Some(Reason::InvalidDate)
            );
        }
    }
    let timestamp = date("2023-11-14T22:13:20Z", 0)?;
    assert_eq!(
        ParsedIsoAttribute::parse("birth_date", timestamp.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidDate)
    );
    let day = date("2023-11-14", 1004)?;
    assert_eq!(
        ParsedIsoAttribute::parse("portrait_capture_date", day.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidDate)
    );
    Ok(())
}

#[test]
fn leap_second_text_is_not_silently_normalized_into_a_different_instant() -> Result<(), TestError> {
    let bytes = date("2016-12-31T23:59:60Z", 0)?;
    let attr = ParsedIsoAttribute::parse("issue_date", bytes.as_bytes(), Profile::Iso2021)?;
    let IsoAttributeValue::Date(value) = attr.value() else {
        return Err(TestError::Missing);
    };
    assert_eq!(value.as_str(), "2016-12-31T23:59:60Z");
    assert_eq!(
        value.unix_seconds().err().map(MdlError::reason),
        Some(Reason::LeapSecondPolicyRequired)
    );
    Ok(())
}

#[test]
fn nonpreferred_date_tag_width_is_an_explicit_edition_difference() -> Result<(), TestError> {
    let encoded = b"\xda\x00\x00\x03\xec\x6a2000-02-29";
    assert!(ParsedIsoAttribute::parse("birth_date", encoded, Profile::Iso2021).is_ok());
    assert!(ParsedIsoAttribute::parse("birth_date", encoded, Profile::Edition2Draft).is_err());
    Ok(())
}
