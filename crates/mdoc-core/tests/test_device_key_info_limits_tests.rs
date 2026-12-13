// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local byte/count/depth budgets are enforced before metadata exposure.

#[path = "support/create_device_key_info.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceKeyInfoErrorReason, ErrorReason, IsoEncodingProfile, KeyInfo,
    MAX_DEVICE_KEY_INFO_ENCODED_BYTES, MAX_KEY_INFO_ENCODED_BYTES, MAX_KEY_INFO_ENTRIES,
    ReaderError, UnverifiedDeviceKeyInfo, WireErrorReason,
};
use support::{TestError, map};

#[test]
fn metadata_entry_count_charges_reserved_and_proprietary_entries() -> Result<(), TestError> {
    for count in [32_u64, 33] {
        let entries: Vec<_> = (0..count)
            .map(|i| MapEntry::new(ValueRef::Negative(i), ValueRef::Null))
            .collect();
        let input = map(&entries)?;
        let result = KeyInfo::parse::<16384>(input.as_bytes(), IsoEncodingProfile::Iso2021);
        if count == 32 {
            assert_eq!(result?.entry_count(), MAX_KEY_INFO_ENTRIES);
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                Some(ErrorReason::DeviceKeyInfo(
                    DeviceKeyInfoErrorReason::TooManyEntries
                ))
            );
        }
    }
    Ok(())
}

#[test]
fn caller_and_model_byte_caps_cover_exact_and_one_over() -> Result<(), TestError> {
    let short = b"\xa1\x69deviceKey\xa0";
    UnverifiedDeviceKeyInfo::parse::<12>(short, IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        UnverifiedDeviceKeyInfo::parse::<11>(short, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    KeyInfo::parse::<3>(b"\xa1\x00\xf6", IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        KeyInfo::parse::<2>(b"\xa1\x00\xf6", IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    for length in [16379_usize, 16380] {
        let bytes = vec![0; length];
        let input = map(&[MapEntry::new(
            ValueRef::Unsigned(0),
            ValueRef::Bytes(&bytes),
        )])?;
        let result = KeyInfo::parse::<65536>(input.as_bytes(), IsoEncodingProfile::Iso2021);
        if length == 16379 {
            assert_eq!(result?.as_encoded().len(), MAX_KEY_INFO_ENCODED_BYTES);
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                Some(ErrorReason::InputTooLarge)
            );
        }
    }
    for length in [65514_usize, 65515] {
        let bytes = vec![0; length];
        let input = map(&[
            MapEntry::new(ValueRef::Text("deviceKey"), ValueRef::Map(&[])),
            MapEntry::new(ValueRef::Text("future"), ValueRef::Bytes(&bytes)),
        ])?;
        let result = UnverifiedDeviceKeyInfo::parse::<131072>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft,
        );
        if length == 65514 {
            assert_eq!(
                result?.as_encoded().len(),
                MAX_DEVICE_KEY_INFO_ENCODED_BYTES
            );
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                Some(ErrorReason::InputTooLarge)
            );
        }
    }
    Ok(())
}

#[test]
fn nested_generic_limits_and_declared_length_overflow_reject_safely() {
    let mut deep = b"\xa1\x69deviceKey\xa1\x00".to_vec();
    deep.extend_from_slice(&[0x81; 17]);
    deep.push(0xf6);
    assert_eq!(
        failure(&deep, IsoEncodingProfile::Iso2021),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
    let overflow = b"\xa1\x69deviceKey\xbb\xff\xff\xff\xff\xff\xff\xff\xff";
    assert_eq!(
        failure(overflow, IsoEncodingProfile::Iso2021),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
}

fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    UnverifiedDeviceKeyInfo::parse::<65_536>(input, profile)
        .err()
        .map(ReaderError::reason)
}
