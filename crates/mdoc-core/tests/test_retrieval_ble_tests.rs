// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact retrieval ble wire boundary regressions.

#[path = "support/create_retrieval.rs"]
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{
    BleAddressType, DeviceRetrievalMethods, IsoEncodingProfile, ReaderError,
    RetrievalErrorReason as Reason, RetrievalField, RetrievalOptions,
};
use support::{TestError, UUID, ble, entry, one, reason};

#[test]
fn all_flag_combinations_preserve_uuid_direction_and_order() -> Result<(), TestError> {
    for peripheral in [false, true] {
        for central in [false, true] {
            let input = ble(peripheral, central, None)?;
            let view = DeviceRetrievalMethods::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Iso2021,
            )?;
            let method = view.methods()?.next().ok_or(TestError::Missing)??;
            let RetrievalOptions::Ble(options) = method.options() else {
                return Err(TestError::Missing);
            };
            assert_eq!(options.supports_mdoc_peripheral_server(), peripheral);
            assert_eq!(options.supports_mdoc_central_client(), central);
            assert_eq!(options.peripheral_server_uuid(), peripheral.then_some(UUID));
            assert_eq!(options.central_client_uuid(), central.then_some(UUID));
            assert_eq!(
                options.as_encoded().as_ptr(),
                method.options_cbor().as_ptr()
            );
            assert!(options.device_address_data().is_none());
            assert!(options.address_type().is_none());
            assert!(options.unverified_l2cap_psm().is_none());
        }
    }
    Ok(())
}
#[test]
fn uuid_presence_must_exactly_follow_each_mode_flag() -> Result<(), TestError> {
    for (extra, field) in [
        (
            entry(10, ValueRef::Bytes(UUID)),
            RetrievalField::PeripheralUuid,
        ),
        (
            entry(11, ValueRef::Bytes(UUID)),
            RetrievalField::CentralUuid,
        ),
    ] {
        let input = ble(false, false, Some(extra))?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(Reason::UuidModeMismatch(field))
        );
    }
    for (flags, field) in [
        ([true, false], RetrievalField::PeripheralUuid),
        ([false, true], RetrievalField::CentralUuid),
    ] {
        let input = one(
            2,
            1,
            ValueRef::Map(&[
                entry(0, ValueRef::Bool(flags[0])),
                entry(1, ValueRef::Bool(flags[1])),
            ]),
        )?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(Reason::UuidModeMismatch(field))
        );
    }
    Ok(())
}
#[test]
fn required_flags_and_uuid_types_have_fixed_reasons() -> Result<(), TestError> {
    for (fields, expected) in [
        (
            vec![],
            Reason::MissingOption(RetrievalField::PeripheralSupport),
        ),
        (
            vec![entry(0, ValueRef::Bool(false))],
            Reason::MissingOption(RetrievalField::CentralSupport),
        ),
        (
            vec![entry(0, ValueRef::Unsigned(1))],
            Reason::ExpectedBoolean(RetrievalField::PeripheralSupport),
        ),
        (
            vec![entry(0, ValueRef::Bool(false)), entry(1, ValueRef::Null)],
            Reason::ExpectedBoolean(RetrievalField::CentralSupport),
        ),
        (
            vec![entry(10, ValueRef::Text("synthetic"))],
            Reason::ExpectedBytes(RetrievalField::PeripheralUuid),
        ),
    ] {
        let input = one(2, 1, ValueRef::Map(&fields))?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(expected)
        );
    }
    Ok(())
}
#[test]
fn uuid_length_and_rfc4122_variant_are_both_required() -> Result<(), TestError> {
    for value in [vec![], vec![0; 15], vec![0; 16], vec![0; 17]] {
        let input = ble(false, false, Some(entry(11, ValueRef::Bytes(&value))))?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(Reason::InvalidUuid(RetrievalField::CentralUuid))
        );
    }
    for variant in [0x00, 0x7f, 0xc0, 0xff] {
        let mut value = *UUID;
        value[8] = variant;
        let input = ble(false, false, Some(entry(10, ValueRef::Bytes(&value))))?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(Reason::InvalidUuid(RetrievalField::PeripheralUuid))
        );
    }
    Ok(())
}
#[test]
fn address_bytes_and_type_are_preserved_without_copying() -> Result<(), TestError> {
    for (kind, expected) in [(0, BleAddressType::Public), (1, BleAddressType::Random)] {
        let address = [1, 2, 3, 4, 5, 6, kind];
        let input = ble(true, false, Some(entry(20, ValueRef::Bytes(&address))))?;
        let view =
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
        let method = view.methods()?.next().ok_or(TestError::Missing)??;
        let RetrievalOptions::Ble(options) = method.options() else {
            return Err(TestError::Missing);
        };
        assert_eq!(options.device_address_data(), Some(&address));
        assert_eq!(options.address_type(), Some(expected));
    }
    Ok(())
}
#[test]
fn address_length_type_and_peripheral_presence_are_checked() -> Result<(), TestError> {
    for (address, expected) in [
        (vec![0; 6], Reason::InvalidAddressLength),
        (vec![0; 8], Reason::InvalidAddressLength),
        (vec![2; 7], Reason::InvalidAddressType),
    ] {
        let input = ble(true, false, Some(entry(20, ValueRef::Bytes(&address))))?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(expected)
        );
    }
    let input = ble(false, true, Some(entry(20, ValueRef::Bytes(&[0; 7]))))?;
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::AddressModeMismatch)
    );
    Ok(())
}
#[test]
fn draft_psm_is_explicitly_unverified_and_2021_schema_is_distinct() -> Result<(), TestError> {
    for hint in [0, 128, 255, u64::MAX] {
        let input = ble(true, false, Some(entry(21, ValueRef::Unsigned(hint))))?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(Reason::UnexpectedOption)
        );
        let view = DeviceRetrievalMethods::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft,
        )?;
        let method = view.methods()?.next().ok_or(TestError::Missing)??;
        let RetrievalOptions::Ble(options) = method.options() else {
            return Err(TestError::Missing);
        };
        assert_eq!(options.unverified_l2cap_psm(), Some(hint));
    }
    let input = ble(false, true, Some(entry(21, ValueRef::Negative(0))))?;
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Edition2Draft)
            .err()
            .map(ReaderError::reason),
        reason(Reason::ExpectedUnsigned(RetrievalField::L2capPsm))
    );
    Ok(())
}

#[test]
fn gatt_flags_cannot_establish_or_rule_out_unverified_l2cap_capability() -> Result<(), TestError> {
    let input = ble(false, false, Some(entry(21, ValueRef::Unsigned(128))))?;
    let view =
        DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Edition2Draft)?;
    let method = view.methods()?.next().ok_or(TestError::Missing)??;
    let RetrievalOptions::Ble(options) = method.options() else {
        return Err(TestError::Missing);
    };
    assert!(!options.supports_mdoc_central_client());
    assert!(!options.supports_mdoc_peripheral_server());
    assert_eq!(options.unverified_l2cap_psm(), Some(128));
    Ok(())
}
