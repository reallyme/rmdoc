// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dedicated EU category expiry and CodeEU structure requirements.
mod support;
use codec_cbor::general::{EncodedCbor, MapEntry, ValueRef};
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_mdl::{
    EuDrivingPrivileges, EuVehicleCategory, MdlError, MdlErrorReason as Reason, ParsedEuAttribute,
};
use support::{TestError, encoded};
fn privilege(
    category: &str,
    expiry: Option<&str>,
    sign: Option<&str>,
    value: Option<&str>,
) -> Result<EncodedCbor, TestError> {
    let expiry = expiry.map(ValueRef::Text);
    let mut code = vec![MapEntry::new(ValueRef::Text("code"), ValueRef::Text("96"))];
    if let Some(sign) = sign {
        code.push(MapEntry::new(ValueRef::Text("sign"), ValueRef::Text(sign)));
    }
    if let Some(value) = value {
        code.push(MapEntry::new(
            ValueRef::Text("value"),
            ValueRef::Text(value),
        ));
    }
    let codes = [ValueRef::Map(&code)];
    let mut fields = vec![MapEntry::new(
        ValueRef::Text("vehicle_category_code"),
        ValueRef::Text(category),
    )];
    if let Some(expiry) = &expiry {
        fields.push(MapEntry::new(
            ValueRef::Text("expiry_date"),
            ValueRef::Tag(1004, expiry),
        ));
    }
    if sign.is_some() || value.is_some() {
        fields.push(MapEntry::new(
            ValueRef::Text("codes"),
            ValueRef::Array(&codes),
        ));
    }
    encoded(&ValueRef::Array(&[ValueRef::Map(&fields)]))
}
#[test]
fn eu_namespace_requires_its_own_privileges_and_category_expiry() -> Result<(), TestError> {
    assert!(EuDrivingPrivileges::parse(b"\x80", Profile::Iso2021)?.is_empty());
    let bytes = privilege("B", Some("2030-01-01"), None, None)?;
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        let view = EuDrivingPrivileges::parse(bytes.as_bytes(), profile)?;
        assert_eq!(view.len(), 1);
        assert_eq!(view.as_encoded(), bytes.as_bytes());
        let item = view.iter()?.next().ok_or(TestError::Missing)??;
        assert_eq!(
            item.expiry_date().ok_or(TestError::Missing)?.as_str(),
            "2030-01-01"
        );
    }
    let bytes = privilege("B", None, None, None)?;
    assert_eq!(
        EuDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::MissingField)
    );
    assert_eq!(
        ParsedEuAttribute::parse("driving_privileges", b"\x80", Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::UnsupportedAttribute)
    );
    Ok(())
}
#[test]
fn article6_categories_are_exact_without_national_or_case_equivalences() -> Result<(), TestError> {
    for name in [
        "AM", "A1", "A2", "A", "B1", "B", "BE", "C1", "C", "C1E", "CE", "D1", "D", "D1E", "DE",
    ] {
        assert_eq!(EuVehicleCategory::from_code(name)?.as_str(), name);
        let bytes = privilege(name, Some("2030-01-01"), None, None)?;
        assert!(EuDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021).is_ok());
    }
    for name in ["b", "B96", "D-national", ""] {
        let bytes = privilege(name, Some("2030-01-01"), None, None)?;
        assert_eq!(
            EuDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
                .err()
                .map(MdlError::reason),
            Some(Reason::InvalidCode)
        );
    }
    Ok(())
}
#[test]
fn code_sign_requires_decimal_text_value_without_float_or_locale_coercion() -> Result<(), TestError>
{
    for sign in ["<", "=", ">", "<=", ">=", "<>"] {
        for value in ["0", "0.5", "-1.25", "+2.50", ".5", "1.", "000.010"] {
            let bytes = privilege("B", Some("2030-01-01"), Some(sign), Some(value))?;
            assert!(EuDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021).is_ok());
        }
    }
    let bytes = privilege("B", Some("2030-01-01"), Some("<="), None)?;
    assert_eq!(
        EuDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::MissingField)
    );
    for value in [
        "", ".", "NaN", "inf", "1e3", "1,5", "--1", "1..2", " 1", "١",
    ] {
        let bytes = privilege("B", Some("2030-01-01"), Some("<="), Some(value))?;
        assert_eq!(
            EuDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
                .err()
                .map(MdlError::reason),
            Some(Reason::InvalidCode)
        );
    }
    let bytes = privilege("B", Some("2030-01-01"), Some("<=?"), Some("1"))?;
    assert_eq!(
        EuDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::InvalidCode)
    );
    Ok(())
}
