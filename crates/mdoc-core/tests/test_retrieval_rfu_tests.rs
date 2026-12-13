// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Draft option-extension tests independent of any radio or peer implementation.

#[path = "support/create_retrieval.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceRetrievalMethods, ErrorReason, IsoEncodingProfile, ReaderError,
    RetrievalErrorReason as Reason, RetrievalOptions, WireErrorReason,
};
use support::{TestError, entry};

#[test]
fn unsigned_rfu_values_are_preserved_without_new_capabilities() -> Result<(), TestError> {
    let nested = [ValueRef::Null];
    for value in [
        ValueRef::Null,
        ValueRef::Bool(true),
        ValueRef::Unsigned(u64::MAX),
        ValueRef::Bytes(b"\xff"),
        ValueRef::Array(&nested),
    ] {
        let extra = entry(u64::MAX, value);
        let input = support::one(
            1,
            1,
            ValueRef::Map(&[
                entry(0, ValueRef::Unsigned(255)),
                entry(1, ValueRef::Unsigned(256)),
                extra,
            ]),
        )?;
        let view = DeviceRetrievalMethods::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft,
        )?;
        let method = view.methods()?.next().ok_or(TestError::Missing)??;
        let RetrievalOptions::Nfc(nfc) = method.options() else {
            return Err(TestError::Missing);
        };
        assert_eq!(nfc.max_command_data_bytes(), 255);
        assert_eq!(nfc.max_response_data_bytes(), 256);
        assert_eq!(view.as_encoded().as_ptr(), input.as_bytes().as_ptr());
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            support::reason(Reason::UnexpectedOption)
        );
    }
    for label in [22, 99, u64::MAX] {
        let input = support::ble(false, false, Some(entry(label, ValueRef::Bytes(b"\xff"))))?;
        let view = DeviceRetrievalMethods::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft,
        )?;
        let method = view.methods()?.next().ok_or(TestError::Missing)??;
        let RetrievalOptions::Ble(ble) = method.options() else {
            return Err(TestError::Missing);
        };
        assert!(!ble.supports_mdoc_peripheral_server());
        assert!(!ble.supports_mdoc_central_client());
        assert_eq!(ble.unverified_l2cap_psm(), None);
    }
    Ok(())
}

#[test]
fn unknown_fields_do_not_relax_known_fields_or_allowed_key_types() -> Result<(), TestError> {
    for key in [ValueRef::Negative(0), ValueRef::Text("future")] {
        let input = support::one(
            1,
            1,
            ValueRef::Map(&[
                entry(0, ValueRef::Unsigned(255)),
                entry(1, ValueRef::Unsigned(256)),
                MapEntry::new(key, ValueRef::Null),
            ]),
        )?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Edition2Draft
            )
            .err()
            .map(ReaderError::reason),
            Some(ErrorReason::Retrieval(Reason::ExpectedUnsignedLabel))
        );
    }
    for (kind, fields, expected) in [
        (
            1,
            vec![
                entry(0, ValueRef::Null),
                entry(1, ValueRef::Unsigned(256)),
                entry(99, ValueRef::Null),
            ],
            Reason::ExpectedUnsigned(mdoc_core::RetrievalField::CommandLimit),
        ),
        (
            2,
            vec![
                entry(0, ValueRef::Bool(false)),
                entry(1, ValueRef::Null),
                entry(99, ValueRef::Null),
            ],
            Reason::ExpectedBoolean(mdoc_core::RetrievalField::CentralSupport),
        ),
        (
            2,
            vec![
                entry(0, ValueRef::Bool(false)),
                entry(1, ValueRef::Bool(false)),
                entry(21, ValueRef::Null),
            ],
            Reason::ExpectedUnsigned(mdoc_core::RetrievalField::L2capPsm),
        ),
    ] {
        let input = support::one(kind, 1, ValueRef::Map(&fields))?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Edition2Draft
            )
            .err()
            .map(ReaderError::reason),
            Some(ErrorReason::Retrieval(expected))
        );
    }
    let duplicate = b"\x81\x83\x01\x01\xa4\x00\x18\xff\x01\x19\x01\x00\x18\x63\xf6\x18\x63\xf5";
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(duplicate, IsoEncodingProfile::Edition2Draft)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
    );
    Ok(())
}
