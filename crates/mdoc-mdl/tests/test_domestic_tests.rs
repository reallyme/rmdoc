// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Domestic privilege class and every constraint remain issuer-specific data.
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_mdl::{DomesticDrivingPrivileges, MdlError, MdlErrorReason as Reason};
use support::{TestError, encoded};
#[test]
fn empty_arrays_and_empty_entries_never_invent_domestic_rights() -> Result<(), TestError> {
    let empty = DomesticDrivingPrivileges::parse(b"\x80", Profile::Iso2021)?;
    assert!(empty.is_empty());
    let entry = DomesticDrivingPrivileges::parse(b"\x81\xa0", Profile::Iso2021)?;
    assert_eq!(entry.len(), 1);
    let item = entry.iter()?.next().ok_or(TestError::Missing)??;
    assert!(item.vehicle_class().is_none());
    assert!(item.restrictions().is_none());
    assert!(item.endorsements().is_none());
    Ok(())
}
#[test]
fn domestic_classes_keep_dates_descriptions_and_all_restrictions() -> Result<(), TestError> {
    let issue = ValueRef::Text("2020-01-01");
    let expiry = ValueRef::Text("2030-01-01");
    let class = [
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_class_code"),
            ValueRef::Text("D"),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_class_description"),
            ValueRef::Text("synthetic local class"),
        ),
        MapEntry::new(ValueRef::Text("issue_date"), ValueRef::Tag(1004, &issue)),
        MapEntry::new(ValueRef::Text("expiry_date"), ValueRef::Tag(1004, &expiry)),
    ];
    let restriction = [
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_restriction_code"),
            ValueRef::Text("DAY"),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_restriction_description"),
            ValueRef::Text("daylight only"),
        ),
    ];
    let endorsement = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_endorsement_description"),
        ValueRef::Text("synthetic endorsement without code"),
    )];
    let restrictions = [ValueRef::Map(&restriction)];
    let endorsements = [ValueRef::Map(&endorsement)];
    let privilege = [
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_class"),
            ValueRef::Map(&class),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_restrictions"),
            ValueRef::Array(&restrictions),
        ),
        MapEntry::new(
            ValueRef::Text("domestic_vehicle_endorsements"),
            ValueRef::Array(&endorsements),
        ),
    ];
    let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&privilege)]))?;
    let view = DomesticDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)?;
    assert_eq!(view.as_encoded().as_ptr(), bytes.as_bytes().as_ptr());
    let item = view.iter()?.next().ok_or(TestError::Missing)??;
    let class = item.vehicle_class().ok_or(TestError::Missing)?;
    assert_eq!(class.code().as_str(), "D");
    assert_eq!(class.description().as_str(), "synthetic local class");
    assert_eq!(
        class.issue_date().ok_or(TestError::Missing)?.as_str(),
        "2020-01-01"
    );
    assert_eq!(
        class.expiry_date().ok_or(TestError::Missing)?.as_str(),
        "2030-01-01"
    );
    let codes = item.restrictions().ok_or(TestError::Missing)?;
    assert_eq!(codes.len(), 1);
    assert!(!codes.is_empty());
    let code = codes.iter()?.next().ok_or(TestError::Missing)??;
    assert_eq!(code.code().ok_or(TestError::Missing)?.as_str(), "DAY");
    assert_eq!(code.description().as_str(), "daylight only");
    let code = item
        .endorsements()
        .ok_or(TestError::Missing)?
        .iter()?
        .next()
        .ok_or(TestError::Missing)??;
    assert!(code.code().is_none());
    assert_eq!(format!("{code:?}"), "DomesticVehicleCode(REDACTED)");
    Ok(())
}
#[test]
fn missing_descriptions_empty_code_arrays_and_unknown_fields_are_rejected() -> Result<(), TestError>
{
    let code = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_restriction_code"),
        ValueRef::Text("DAY"),
    )];
    let codes = [ValueRef::Map(&code)];
    let fields = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_restrictions"),
        ValueRef::Array(&codes),
    )];
    let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&fields)]))?;
    assert_eq!(
        DomesticDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::MissingField)
    );
    let fields = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_endorsements"),
        ValueRef::Array(&[]),
    )];
    let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&fields)]))?;
    assert_eq!(
        DomesticDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::EmptyCodes)
    );
    let fields = [MapEntry::new(
        ValueRef::Text("future"),
        ValueRef::Bool(true),
    )];
    let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&fields)]))?;
    assert_eq!(
        DomesticDrivingPrivileges::parse(bytes.as_bytes(), Profile::Edition2Draft)
            .err()
            .map(MdlError::reason),
        Some(Reason::UnexpectedField)
    );
    Ok(())
}

#[test]
fn domestic_local_count_limits_and_required_class_description_are_enforced() -> Result<(), TestError>
{
    let entries = (0..65).map(|_| ValueRef::Map(&[])).collect::<Vec<_>>();
    let bytes = encoded(&ValueRef::Array(&entries))?;
    assert_eq!(
        DomesticDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::ResourceLimit)
    );
    let code = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_restriction_description"),
        ValueRef::Text("synthetic"),
    )];
    let codes = (0..65).map(|_| ValueRef::Map(&code)).collect::<Vec<_>>();
    let fields = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_restrictions"),
        ValueRef::Array(&codes),
    )];
    let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&fields)]))?;
    assert_eq!(
        DomesticDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::ResourceLimit)
    );
    let class = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_class_code"),
        ValueRef::Text("D"),
    )];
    let fields = [MapEntry::new(
        ValueRef::Text("domestic_vehicle_class"),
        ValueRef::Map(&class),
    )];
    let bytes = encoded(&ValueRef::Array(&[ValueRef::Map(&fields)]))?;
    assert_eq!(
        DomesticDrivingPrivileges::parse(bytes.as_bytes(), Profile::Iso2021)
            .err()
            .map(MdlError::reason),
        Some(Reason::MissingField)
    );
    Ok(())
}
