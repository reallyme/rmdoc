// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ISO field semantics, exact borrowed representation and malicious inputs.

mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_mdl::{
    IsoAttribute, IsoAttributeValue, MdlError, MdlErrorReason as Reason, ParsedIsoAttribute,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::{TestError, encoded};
assert_impl_all!(ParsedIsoAttribute<'static>: Send, Sync);
assert_not_impl_any!(ParsedIsoAttribute<'static>: Clone, Copy, core::fmt::Display);

#[test]
fn latin1_counts_characters_preserves_empty_and_rejects_nonlatin() -> Result<(), TestError> {
    for name in [
        "family_name",
        "given_name",
        "issuing_authority",
        "document_number",
        "administrative_number",
        "birth_place",
        "resident_address",
        "resident_city",
        "resident_state",
        "resident_postal_code",
    ] {
        for text in ["".to_owned(), "é".repeat(150)] {
            let bytes = encoded(&ValueRef::Text(&text))?;
            let value = ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)?;
            let IsoAttributeValue::Text(actual) = value.value() else {
                return Err(TestError::Missing);
            };
            assert_eq!(actual.as_str(), text);
            assert_eq!(value.as_encoded().as_ptr(), bytes.as_bytes().as_ptr());
        }
        for text in ["A".repeat(151), "Ā".to_owned()] {
            let bytes = encoded(&ValueRef::Text(&text))?;
            assert_eq!(
                ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                    .err()
                    .map(MdlError::reason),
                Some(Reason::InvalidText)
            );
        }
    }
    Ok(())
}
#[test]
fn national_characters_and_empty_distinguishing_sign_are_separate() -> Result<(), TestError> {
    let bytes = encoded(&ValueRef::Text("名字"))?;
    for name in [
        "family_name_national_character",
        "given_name_national_character",
    ] {
        assert!(ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Edition2Draft).is_ok());
    }
    let empty = encoded(&ValueRef::Text(""))?;
    assert!(
        ParsedIsoAttribute::parse("un_distinguishing_sign", empty.as_bytes(), Profile::Iso2021)
            .is_ok()
    );
    Ok(())
}
#[test]
fn country_and_jurisdiction_syntax_is_exact_and_never_normalized() -> Result<(), TestError> {
    for name in ["issuing_country", "nationality", "resident_country"] {
        for text in ["US", "MT"] {
            let bytes = encoded(&ValueRef::Text(text))?;
            let attr = ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)?;
            let IsoAttributeValue::Country(country) = attr.value() else {
                return Err(TestError::Missing);
            };
            assert_eq!(country.as_str(), text);
        }
        for text in ["us", "U", "USA", "", "ＵＳ"] {
            let bytes = encoded(&ValueRef::Text(text))?;
            assert_eq!(
                ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                    .err()
                    .map(MdlError::reason),
                Some(Reason::InvalidCountry)
            );
        }
    }
    for text in ["US-CA", "MT-01", "GB-ENG"] {
        let bytes = encoded(&ValueRef::Text(text))?;
        assert!(
            ParsedIsoAttribute::parse("issuing_jurisdiction", bytes.as_bytes(), Profile::Iso2021)
                .is_ok()
        );
    }
    for text in ["US", "US-", "US-ca", "USA-CA", "US-ABCD"] {
        let bytes = encoded(&ValueRef::Text(text))?;
        assert_eq!(
            ParsedIsoAttribute::parse("issuing_jurisdiction", bytes.as_bytes(), Profile::Iso2021)
                .err()
                .map(MdlError::reason),
            Some(Reason::InvalidCountry)
        );
    }
    Ok(())
}
#[test]
fn full_width_unsigned_and_closed_code_choices_are_not_coerced() -> Result<(), TestError> {
    for name in ["height", "weight", "age_in_years", "age_birth_year"] {
        let bytes = encoded(&ValueRef::Unsigned(u64::MAX))?;
        let attr = ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)?;
        let IsoAttributeValue::Unsigned(number) = attr.value() else {
            return Err(TestError::Missing);
        };
        assert_eq!(number.value()?, u64::MAX);
    }
    for number in [0, 1, 2, 9] {
        let bytes = encoded(&ValueRef::Unsigned(number))?;
        assert!(ParsedIsoAttribute::parse("sex", bytes.as_bytes(), Profile::Edition2Draft).is_ok());
    }
    let bytes = encoded(&ValueRef::Unsigned(3))?;
    assert_eq!(
        ParsedIsoAttribute::parse("sex", bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidCode)
    );
    for (name, good, bad) in [
        ("eye_colour", "grey", "gray"),
        ("hair_colour", "blond", "Blond"),
    ] {
        let bytes = encoded(&ValueRef::Text(good))?;
        assert!(ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021).is_ok());
        let bytes = encoded(&ValueRef::Text(bad))?;
        assert_eq!(
            ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)
                .err()
                .map(MdlError::reason),
            Some(Reason::InvalidCode)
        );
    }
    Ok(())
}
#[test]
fn booleans_absence_unknown_fields_and_binary_carriers_are_distinct() -> Result<(), TestError> {
    for flag in [false, true] {
        let bytes = encoded(&ValueRef::Bool(flag))?;
        let attr = ParsedIsoAttribute::parse("age_over_18", bytes.as_bytes(), Profile::Iso2021)?;
        assert_eq!(attr.field(), IsoAttribute::AgeOver(18));
        let IsoAttributeValue::Flag(actual) = attr.value() else {
            return Err(TestError::Missing);
        };
        assert_eq!(actual.value()?, flag);
        assert_eq!(format!("{attr:?}"), "ParsedIsoAttribute(REDACTED)");
        assert_eq!(format!("{:?}", attr.value()), "IsoAttributeValue(REDACTED)");
    }
    for value in [
        ValueRef::Null,
        ValueRef::Unsigned(0),
        ValueRef::Text("true"),
    ] {
        let bytes = encoded(&value)?;
        assert_eq!(
            ParsedIsoAttribute::parse("age_over_18", bytes.as_bytes(), Profile::Iso2021)
                .err()
                .map(MdlError::reason),
            Some(Reason::IncorrectType)
        );
    }
    for name in [
        "portrait",
        "signature_usual_mark",
        "biometric_template_face",
        "biometric_template_signature_sign",
    ] {
        let bytes = encoded(&ValueRef::Bytes(b"synthetic opaque binary"))?;
        let attr = ParsedIsoAttribute::parse(name, bytes.as_bytes(), Profile::Iso2021)?;
        let IsoAttributeValue::Bytes(actual) = attr.value() else {
            return Err(TestError::Missing);
        };
        assert_eq!(actual.as_bytes(), b"synthetic opaque binary");
    }
    assert_eq!(IsoAttribute::from_identifier("extension")?, None);
    for name in ["age_over_1", "age_over_100", "age_over_ab", "age_over_１８"] {
        assert_eq!(
            IsoAttribute::from_identifier(name)
                .err()
                .map(MdlError::reason),
            Some(Reason::InvalidAgeThreshold)
        );
    }
    assert!(IsoAttribute::FamilyName.mandatory_on_credential());
    assert!(!IsoAttribute::Height.mandatory_on_credential());
    Ok(())
}
#[test]
fn malformed_and_oversized_values_fail_without_disclosing_data() -> Result<(), TestError> {
    for bytes in [
        b"".as_slice(),
        b"\x7b\xff\xff\xff\xff\xff\xff\xff\xff",
        b"\x61\xff",
        b"\x61A\x00",
    ] {
        assert!(ParsedIsoAttribute::parse("family_name", bytes, Profile::Iso2021).is_err());
    }
    let text = "x".repeat(8193);
    let bytes = encoded(&ValueRef::Text(&text))?;
    let error = ParsedIsoAttribute::parse(
        "family_name_national_character",
        bytes.as_bytes(),
        Profile::Iso2021,
    )
    .err()
    .ok_or(TestError::Missing)?;
    assert_eq!(error.reason(), Reason::ResourceLimit);
    assert!(!error.to_string().contains(&text));
    Ok(())
}
