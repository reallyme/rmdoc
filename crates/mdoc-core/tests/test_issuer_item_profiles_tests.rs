// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! 2021 versus DIS encoding rules, deep policy and exact payloads.

use codec_cbor::general::{CborError, Limits, Profile, ValueRef, encode};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, IssuerSignedItemBytes, ReaderError, WireErrorReason,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use thiserror::Error;

#[derive(Debug, Error)]
enum TestError {
    #[error("reader test failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic encoding failed")]
    Codec(#[from] CborError),
}

fn wrap(payload: &[u8]) -> Result<Vec<u8>, CborError> {
    let bytes = ValueRef::Bytes(payload);
    Ok(encode(
        &ValueRef::Tag(24, &bytes),
        Profile::preferred(),
        Limits::default(),
    )?
    .as_bytes()
    .to_vec())
}

fn fixture(value: &[u8]) -> Result<Vec<u8>, CborError> {
    // Fixed schema fixture, deliberately not a general CBOR encoder.
    let mut payload = b"\xa4\x68digestID\x00\x66random\x50".to_vec();
    payload.extend_from_slice(&[0; 16]);
    payload.extend_from_slice(b"\x71elementIdentifier\x6bage_over_21\x6celementValue");
    payload.extend_from_slice(value);
    wrap(&payload)
}

fn reason(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    IssuerSignedItemBytes::parse::<4096>(input, profile)
        .err()
        .map(ReaderError::reason)
}

#[test]
fn wide_tags_and_floats_remain_valid_for_2021_but_fail_draft_preferred_rules()
-> Result<(), TestError> {
    for value in [
        &[0xf9, 0x3e, 0][..],          // Preferred 1.5.
        &[0xfa, 0x3f, 0xc0, 0, 0][..], // Same value at a wider width.
        &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0][..],
        &[0xd9, 0, 1, 0][..], // Wide tag 1 wrapping integer zero.
    ] {
        let input = fixture(value)?;
        let parsed = IssuerSignedItemBytes::parse::<4096>(&input, IsoEncodingProfile::Iso2021)?;
        assert_eq!(parsed.element_value_cbor(), value);
        assert_eq!(
            reason(&input, IsoEncodingProfile::Edition2Draft),
            if value.len() == 3 {
                None
            } else {
                Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
            }
        );
    }
    let preferred = fixture(&[0])?;
    let mut wide = vec![0xd9, 0, 24];
    wide.extend_from_slice(&preferred[2..]);
    IssuerSignedItemBytes::parse::<4096>(&wide, IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        reason(&wide, IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    Ok(())
}

#[test]
fn nonminimal_types_zero_through_five_are_rejected_even_under_arrays_and_tags()
-> Result<(), TestError> {
    for value in [
        &[0x18, 0][..],
        &[0x38, 0][..],
        &[0x58, 0][..],
        &[0x78, 0][..],
        &[0x98, 0][..],
        &[0xb8, 0][..],
        &[0x81, 0x18, 0][..],
        &[0xc1, 0x81, 0x18, 0][..],
        &[0xa1, 0, 0x81, 0x18, 0][..],
    ] {
        let input = fixture(value)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            assert_eq!(
                reason(&input, profile),
                Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
            );
        }
    }
    Ok(())
}

#[test]
fn unsorted_unique_maps_and_negative_full_range_values_remain_exact() -> Result<(), TestError> {
    for value in [
        &[0xa2, 2, 0, 1, 0][..],
        &[0xa2, 1, 0, 2, 0][..],
        &[0x3b, 255, 255, 255, 255, 255, 255, 255, 255][..],
    ] {
        let input = fixture(value)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let parsed = IssuerSignedItemBytes::parse::<4096>(&input, profile)?;
            assert_eq!(parsed.element_value_cbor(), value);
            assert_eq!(parsed.as_encoded(), input);
        }
    }
    Ok(())
}

#[test]
fn indefinite_nested_containers_duplicates_and_invalid_utf8_are_rejected() -> Result<(), TestError>
{
    for (value, expected) in [
        (&[0x9f, 0xff][..], WireErrorReason::EncodingRule),
        (&[0x81, 0x5f, 0xff][..], WireErrorReason::EncodingRule),
        (&[0xa2, 1, 0, 1, 1][..], WireErrorReason::DuplicateKey),
        (
            &[0xa2, 0x81, 0, 0, 0x81, 0, 1][..],
            WireErrorReason::DuplicateKey,
        ),
        (&[0x61, 0xff][..], WireErrorReason::InvalidText),
    ] {
        let input = fixture(value)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            assert_eq!(reason(&input, profile), Some(ErrorReason::Wire(expected)));
        }
    }
    Ok(())
}

#[test]
fn local_depth_and_entry_limits_bound_arbitrary_element_values() -> Result<(), TestError> {
    for (depth, expected) in [
        (15, None),
        (16, Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))),
    ] {
        let mut value = vec![0x81; depth];
        value.push(0);
        let input = fixture(&value)?;
        assert_eq!(reason(&input, IsoEncodingProfile::Iso2021), expected);
    }
    let mut value = vec![0x99, 1, 1]; // 257 array entries exceeds the local 256 cap.
    value.extend_from_slice(&[0; 257]);
    assert_eq!(
        reason(&fixture(&value)?, IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn arbitrary_opaque_byte_string_values_keep_the_exact_child_item(payload in proptest::collection::vec(any::<u8>(), 0..512)) {
        let value = encode(&ValueRef::Bytes(&payload), Profile::preferred(), Limits::default())?;
        let input = fixture(value.as_bytes())?;
        let parsed = IssuerSignedItemBytes::parse::<4096>(&input, IsoEncodingProfile::Iso2021)?;
        prop_assert_eq!(parsed.element_value_cbor(), value.as_bytes());
        prop_assert_eq!(parsed.as_encoded(), input.as_slice());
    }
}
