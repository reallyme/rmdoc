// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact issuer-item bytes, protected borrows, typed schema and observable limits.

use codec_cbor::general::{CborError, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    BorrowedElementIdentifier, DigestId, ErrorReason, IsoEncodingProfile, IssuerItemErrorReason,
    IssuerSignedItemBytes, ReaderError, SensitiveBytes, WireErrorReason,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use thiserror::Error;

assert_not_impl_any!(IssuerSignedItemBytes<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(BorrowedElementIdentifier<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(DigestId: Clone, Copy, core::fmt::Debug, core::fmt::Display);
assert_impl_all!(DigestId: zeroize::Zeroize, zeroize::ZeroizeOnDrop);

#[derive(Debug, Error)]
enum TestError {
    #[error("reader test failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic encoding failed")]
    Codec(#[from] CborError),
}

fn item(fields: &[MapEntry<'_>]) -> Result<Vec<u8>, TestError> {
    let model = encode(
        &ValueRef::Map(fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    let bytes = ValueRef::Bytes(model.as_bytes());
    Ok(encode(
        &ValueRef::Tag(24, &bytes),
        Profile::preferred(),
        Limits::default(),
    )?
    .as_bytes()
    .to_vec())
}
fn reason(input: &[u8]) -> Option<ErrorReason> {
    IssuerSignedItemBytes::parse::<4096>(input, IsoEncodingProfile::Iso2021)
        .err()
        .map(ReaderError::reason)
}

#[test]
fn unsorted_fields_full_u64_null_and_every_received_span_are_preserved() -> Result<(), TestError> {
    let nonce = [7; 16];
    let fields = [
        MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Null),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&nonce)),
        MapEntry::new(
            ValueRef::Text("elementIdentifier"),
            ValueRef::Text("synthetic-sensitive-value"),
        ),
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(u64::MAX)),
    ];
    let owner = SensitiveBytes::<4096>::copy_from_slice(&item(&fields)?)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let parsed = IssuerSignedItemBytes::parse::<4096>(owner.as_slice(), profile)?;
        assert_eq!(parsed.as_encoded(), owner.as_slice());
        assert_eq!(parsed.as_encoded().as_ptr(), owner.as_slice().as_ptr());
        assert_eq!(parsed.profile(), profile);
        assert_eq!(parsed.digest_id().value(), u64::MAX);
        assert_eq!(parsed.random(), nonce);
        assert_eq!(
            parsed.element_identifier().as_str(),
            "synthetic-sensitive-value"
        );
        assert_eq!(parsed.element_value_cbor(), &[0xf6]);
        for span in [
            parsed.as_payload(),
            parsed.random(),
            parsed.element_identifier().as_str().as_bytes(),
            parsed.element_value_cbor(),
        ] {
            assert!(
                owner
                    .as_slice()
                    .windows(span.len())
                    .any(|window| core::ptr::eq(window.as_ptr(), span.as_ptr()))
            );
        }
        assert_eq!(format!("{parsed:?}"), "IssuerSignedItemBytes(REDACTED)");
        assert_eq!(
            format!("{:?}", parsed.element_identifier()),
            "BorrowedElementIdentifier(REDACTED)"
        );
    }
    Ok(())
}

#[test]
fn each_required_field_and_its_exact_type_are_checked() -> Result<(), TestError> {
    let nonce = [0; 16];
    let keys = ["digestID", "random", "elementIdentifier", "elementValue"];
    let missing = [
        IssuerItemErrorReason::MissingDigestId,
        IssuerItemErrorReason::MissingRandom,
        IssuerItemErrorReason::MissingIdentifier,
        IssuerItemErrorReason::MissingValue,
    ];
    for (omitted, expected) in missing.iter().enumerate() {
        let fields: Vec<MapEntry<'_>> = keys
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != omitted)
            .map(|(i, key)| {
                MapEntry::new(
                    ValueRef::Text(key),
                    match i {
                        0 => ValueRef::Unsigned(0),
                        1 => ValueRef::Bytes(&nonce),
                        2 => ValueRef::Text("synthetic"),
                        _ => ValueRef::Null,
                    },
                )
            })
            .collect();
        assert_eq!(
            reason(&item(&fields)?),
            Some(ErrorReason::IssuerItem(*expected))
        );
    }
    for (changed, expected) in [
        (0, IssuerItemErrorReason::InvalidDigestId),
        (1, IssuerItemErrorReason::InvalidRandom),
        (2, IssuerItemErrorReason::InvalidIdentifier),
    ] {
        let fields: Vec<MapEntry<'_>> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                MapEntry::new(
                    ValueRef::Text(key),
                    if i == changed {
                        ValueRef::Null
                    } else {
                        match i {
                            0 => ValueRef::Unsigned(0),
                            1 => ValueRef::Bytes(&nonce),
                            2 => ValueRef::Text("synthetic"),
                            _ => ValueRef::Null,
                        }
                    },
                )
            })
            .collect();
        assert_eq!(
            reason(&item(&fields)?),
            Some(ErrorReason::IssuerItem(expected))
        );
    }
    Ok(())
}

#[test]
fn random_length_and_identifier_bounds_are_observable_checks_only() -> Result<(), TestError> {
    for (nonce, name, expected) in [
        (
            &[0; 15][..],
            "synthetic",
            Some(ErrorReason::IssuerItem(
                IssuerItemErrorReason::RandomTooShort,
            )),
        ),
        (&[0; 16][..], "synthetic", None),
        (&[0; 32][..], "é", None),
        (&[0; 16][..], "", Some(ErrorReason::EmptyIdentifier)),
    ] {
        let fields = [
            MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(0)),
            MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(nonce)),
            MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(name)),
            MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Bool(true)),
        ];
        assert_eq!(reason(&item(&fields)?), expected);
    }
    for count in [255, 256] {
        let name = "x".repeat(count);
        let fields = [
            MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(0)),
            MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
            MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(&name)),
            MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Bool(true)),
        ];
        assert_eq!(
            reason(&item(&fields)?),
            if count == 255 {
                None
            } else {
                Some(ErrorReason::IdentifierTooLong)
            }
        );
    }
    Ok(())
}

#[test]
fn draft_rfu_is_preserved_without_becoming_an_accepted_2021_field() -> Result<(), TestError> {
    let fields = [
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
        MapEntry::new(
            ValueRef::Text("elementIdentifier"),
            ValueRef::Text("synthetic"),
        ),
        MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Null),
        MapEntry::new(
            ValueRef::Text("synthetic-extension"),
            ValueRef::Unsigned(99),
        ),
    ];
    let encoded = item(&fields)?;
    assert_eq!(
        reason(&encoded),
        Some(ErrorReason::IssuerItem(
            IssuerItemErrorReason::UnexpectedField
        ))
    );
    let parsed = IssuerSignedItemBytes::parse::<4096>(&encoded, IsoEncodingProfile::Edition2Draft)?;
    assert_eq!(parsed.as_encoded(), encoded);
    Ok(())
}

#[test]
fn invalid_embedded_model_map_keys_and_duplicates_have_fixed_reasons() -> Result<(), TestError> {
    for (payload, expected) in [
        (
            &[0][..],
            ErrorReason::IssuerItem(IssuerItemErrorReason::ExpectedMap),
        ),
        (
            &[0xa1, 0, 0][..],
            ErrorReason::IssuerItem(IssuerItemErrorReason::ExpectedTextKey),
        ),
        (
            &[0xa2, 0, 0, 0, 1][..],
            ErrorReason::Wire(WireErrorReason::DuplicateKey),
        ),
        (
            &[0xa1, 0x61, 0xff, 0][..],
            ErrorReason::Wire(WireErrorReason::InvalidText),
        ),
        (
            &[0, 1][..],
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
        (&[][..], ErrorReason::Wire(WireErrorReason::MalformedCbor)),
    ] {
        let value = ValueRef::Bytes(payload);
        let encoded = encode(
            &ValueRef::Tag(24, &value),
            Profile::preferred(),
            Limits::default(),
        )?;
        assert_eq!(reason(encoded.as_bytes()), Some(expected));
    }
    Ok(())
}

#[test]
fn exact_and_over_byte_limit_precede_model_work() -> Result<(), TestError> {
    let fields = [
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
        MapEntry::new(
            ValueRef::Text("elementIdentifier"),
            ValueRef::Text("synthetic"),
        ),
        MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Null),
    ];
    let input = item(&fields)?;
    assert_eq!(
        IssuerSignedItemBytes::parse::<0>(&input, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let payload = {
        let parsed = IssuerSignedItemBytes::parse::<4096>(&input, IsoEncodingProfile::Iso2021)?;
        parsed.element_value_cbor()
    };
    assert_eq!(payload, &[0xf6]);
    Ok(())
}

const KNOWN_ITEM: &[u8] = &[
    216, 24, 88, 79, 164, 104, 100, 105, 103, 101, 115, 116, 73, 68, 0, 102, 114, 97, 110, 100,
    111, 109, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 113, 101, 108, 101, 109, 101,
    110, 116, 73, 100, 101, 110, 116, 105, 102, 105, 101, 114, 107, 97, 103, 101, 95, 111, 118,
    101, 114, 95, 50, 49, 108, 101, 108, 101, 109, 101, 110, 116, 86, 97, 108, 117, 101, 245,
];

#[test]
fn independent_known_wire_accepts_exact_byte_limit_and_rejects_one_less() -> Result<(), ReaderError>
{
    const BELOW: usize = match KNOWN_ITEM.len().checked_sub(1) {
        Some(value) => value,
        None => 0,
    };
    let parsed = IssuerSignedItemBytes::parse::<{ KNOWN_ITEM.len() }>(
        KNOWN_ITEM,
        IsoEncodingProfile::Iso2021,
    )?;
    assert_eq!(parsed.element_identifier().as_str(), "age_over_21");
    assert_eq!(parsed.element_value_cbor(), &[0xf5]);
    assert_eq!(
        IssuerSignedItemBytes::parse::<BELOW>(KNOWN_ITEM, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
