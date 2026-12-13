// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Category/date/code structures never imply an unconditional driving entitlement.
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_mdl::{DrivingPrivileges, MdlError, MdlErrorReason as Reason};
use support::{TestError, encoded};
#[test]
fn empty_explicit_privileges_and_preserved_category_codes_are_distinct() -> Result<(), TestError> {
    let empty = DrivingPrivileges::parse(b"\x80", Profile::Iso2021)?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    let bytes = support::privilege("B")?;
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        let view = DrivingPrivileges::parse(bytes.as_bytes(), profile)?;
        assert_eq!(view.len(), 1);
        assert_eq!(view.as_encoded().as_ptr(), bytes.as_bytes().as_ptr());
        let item = view.iter()?.next().ok_or(TestError::Missing)??;
        assert_eq!(item.vehicle_category_code().as_str(), "B");
        assert!(item.issue_date().is_none());
        assert!(item.expiry_date().is_none());
        assert!(item.codes().is_none());
        assert_eq!(format!("{item:?}"), "DrivingPrivilege(REDACTED)");
    }
    Ok(())
}
#[test]
fn dates_and_every_restriction_component_are_retained() -> Result<(), TestError> {
    let issue = ValueRef::Text("2020-01-01");
    let expiry = ValueRef::Text("2030-01-01");
    let code = [
        MapEntry::new(ValueRef::Text("code"), ValueRef::Text("01.01")),
        MapEntry::new(ValueRef::Text("sign"), ValueRef::Text("=")),
        MapEntry::new(ValueRef::Text("value"), ValueRef::Text("1")),
    ];
    let codes = [ValueRef::Map(&code)];
    let privilege = [
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("issue_date"), ValueRef::Tag(1004, &issue)),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
        MapEntry::new(ValueRef::Text("codes"), ValueRef::Array(&codes)),
    ];
    let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&privilege)]))?;
    let view = DrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)?;
    let entry = view.iter()?.next().ok_or(TestError::Missing)??;
    assert_eq!(
        entry.issue_date().ok_or(TestError::Missing)?.as_str(),
        "2020-01-01"
    );
    assert_eq!(
        entry.expiry_date().ok_or(TestError::Missing)?.as_str(),
        "2030-01-01"
    );
    let codes = entry.codes().ok_or(TestError::Missing)?;
    assert_eq!(codes.len(), 1);
    assert!(!codes.is_empty());
    let code = codes.iter()?.next().ok_or(TestError::Missing)??;
    assert_eq!(code.code().as_str(), "01.01");
    assert_eq!(code.sign().ok_or(TestError::Missing)?.as_str(), "=");
    assert_eq!(code.value().ok_or(TestError::Missing)?.as_str(), "1");
    Ok(())
}
#[test]
fn missing_category_empty_codes_wrong_dates_and_reversed_windows_are_rejected()
-> Result<(), TestError> {
    let category = || MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B"));
    let start = ValueRef::Text("2030-01-01");
    let end = ValueRef::Text("2020-01-01");
    for (fields, reason) in [
        (vec![], Reason::MissingField),
        (
            vec![
                category(),
                MapEntry::new(ValueRef::Text("codes"), ValueRef::Array(&[])),
            ],
            Reason::EmptyCodes,
        ),
        (
            vec![
                category(),
                MapEntry::new(ValueRef::Text("issue_date"), ValueRef::Text("2020-01-01")),
            ],
            Reason::IncorrectType,
        ),
        (
            vec![
                category(),
                MapEntry::new(ValueRef::Text("issue_date"), ValueRef::Tag(1004, &start)),
                MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &end)),
            ],
            Reason::InvalidDateInterval,
        ),
    ] {
        let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&fields)]))?;
        assert_eq!(
            DrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
                .err()
                .map(MdlError::reason),
            Some(reason)
        );
    }
    Ok(())
}
#[test]
fn edition_specific_extensions_and_local_count_bounds_are_explicit() -> Result<(), TestError> {
    let fields = [
        MapEntry::new(ValueRef::Text("vehicle_category_code"), ValueRef::Text("B")),
        MapEntry::new(ValueRef::Text("future"), ValueRef::Bool(true)),
    ];
    let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&fields)]))?;
    assert_eq!(
        DrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::UnexpectedField)
    );
    assert!(DrivingPrivileges::parse(bytes.as_bytes(), Profile::Edition2Draft).is_ok());
    let fields = [MapEntry::new(
        ValueRef::Text("vehicle_category_code"),
        ValueRef::Text("B"),
    )];
    let values = (0..65).map(|_| ValueRef::Map(&fields)).collect::<Vec<_>>();
    let bytes = encoded(&ValueRef::Array(&values))?;
    assert_eq!(
        DrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::ResourceLimit)
    );
    let values = values.get(..64).ok_or(TestError::Missing)?;
    let bytes = encoded(&ValueRef::Array(values))?;
    assert_eq!(
        DrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)?.len(),
        64
    );
    Ok(())
}
