// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validity wire envelopes never imply calendar or temporal-policy acceptance.

use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, MsoErrorReason, MsoField, ReaderError,
    UnverifiedMsoValidityInfo, WireErrorReason,
};
use thiserror::Error;

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic validity codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic validity model operation failed")]
    Reader(#[from] ReaderError),
}
fn validity(
    omit: Option<&str>,
    replacement: Option<(&str, ValueRef<'_>)>,
) -> Result<EncodedCbor, TestError> {
    let date = ValueRef::Text("2026-01-01T00:00:00Z");
    let mut fields = Vec::new();
    for name in ["signed", "validFrom", "validUntil"] {
        if Some(name) != omit {
            fields.push(MapEntry::new(ValueRef::Text(name), ValueRef::Tag(0, &date)));
        }
    }
    if let Some((name, value)) = replacement {
        fields.push(MapEntry::new(ValueRef::Text(name), value));
    }
    Ok(encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?)
}

#[test]
fn golden_tag_zero_text_and_absent_update_remain_exact() -> Result<(), TestError> {
    let input = validity(None, None)?;
    assert_eq!(input.as_bytes().len(), 95);
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = UnverifiedMsoValidityInfo::parse::<95>(input.as_bytes(), profile)?;
        assert!(view.expected_update().is_none());
        for date in [view.signed(), view.valid_from(), view.valid_until()] {
            assert_eq!(date.unvalidated_text(), "2026-01-01T00:00:00Z");
            assert_eq!(date.as_encoded(), b"\xc0\x742026-01-01T00:00:00Z");
            assert!(
                input
                    .as_bytes()
                    .windows(date.as_encoded().len())
                    .any(|w| core::ptr::eq(w, date.as_encoded()))
            );
            assert_eq!(format!("{date:?}"), "UnverifiedMsoTimestamp(REDACTED)");
        }
        assert_eq!(format!("{view:?}"), "UnverifiedMsoValidityInfo(REDACTED)");
    }
    assert_eq!(
        UnverifiedMsoValidityInfo::parse::<94>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

#[test]
fn unverified_text_cannot_be_confused_with_a_checked_instant_or_window() -> Result<(), TestError> {
    // A wire view deliberately retains semantically invalid dates. Its type has
    // no instant conversion/comparison or validity-success API. The semantic
    // decoder and authenticated clock/certificate policy are separate gates.
    for text in [
        "",
        "2026-99-99T99:99:99Z",
        "2026-01-01T00:00:00.1Z",
        "2026-01-01T00:00:00+01:00",
        "not-a-date",
    ] {
        let date = ValueRef::Text(text);
        let input = validity(Some("signed"), Some(("signed", ValueRef::Tag(0, &date))))?;
        let view = UnverifiedMsoValidityInfo::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021,
        )?;
        assert_eq!(view.signed().unvalidated_text(), text);
    }
    Ok(())
}

#[test]
fn mandatory_and_optional_fields_require_tag_zero_text_envelopes() -> Result<(), TestError> {
    for (name, field) in [
        ("signed", MsoField::Signed),
        ("validFrom", MsoField::ValidFrom),
        ("validUntil", MsoField::ValidUntil),
    ] {
        let input = validity(Some(name), None)?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(ErrorReason::Mso(MsoErrorReason::MissingField(field)))
        );
    }
    for invalid in [
        ValueRef::Null,
        ValueRef::Text("2026-01-01T00:00:00Z"),
        ValueRef::Unsigned(0),
    ] {
        let input = validity(None, Some(("expectedUpdate", invalid)))?;
        assert_eq!(
            failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
            Some(ErrorReason::Mso(MsoErrorReason::ExpectedTimestamp(
                MsoField::ExpectedUpdate
            )))
        );
    }
    let null = ValueRef::Null;
    let input = validity(None, Some(("expectedUpdate", ValueRef::Tag(0, &null))))?;
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
        Some(ErrorReason::Mso(MsoErrorReason::ExpectedTimestamp(
            MsoField::ExpectedUpdate
        )))
    );
    let date = ValueRef::Text("2027-01-01T00:00:00Z");
    let input = validity(None, Some(("expectedUpdate", ValueRef::Tag(0, &date))))?;
    assert!(
        UnverifiedMsoValidityInfo::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?
            .expected_update()
            .is_some()
    );
    Ok(())
}

#[test]
fn draft_unknown_fields_and_local_byte_caps_have_explicit_dispositions() -> Result<(), TestError> {
    for length in [3991_usize, 3992] {
        let bytes = vec![0; length];
        let input = validity(None, Some(("future", ValueRef::Bytes(&bytes))))?;
        let result = UnverifiedMsoValidityInfo::parse::<8192>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft,
        );
        if length == 3991 {
            assert_eq!(result?.as_encoded().len(), 4096);
            assert_eq!(
                failure(input.as_bytes(), IsoEncodingProfile::Iso2021),
                Some(ErrorReason::Mso(MsoErrorReason::UnexpectedField(
                    MsoField::ValidityInfo
                )))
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
fn duplicate_labels_and_invalid_text_never_yield_date_views() {
    for (input, reason) in [
        (
            &b"\xa2\x66signed\xc0\x60\x66signed\xc0\x60"[..],
            WireErrorReason::DuplicateKey,
        ),
        (
            &b"\xa1\x66signed\xc0\x61\xff"[..],
            WireErrorReason::InvalidText,
        ),
        (&b"\xa1\x66signed\xc0"[..], WireErrorReason::MalformedCbor),
    ] {
        assert_eq!(
            failure(input, IsoEncodingProfile::Iso2021),
            Some(ErrorReason::Wire(reason))
        );
    }
}
fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    UnverifiedMsoValidityInfo::parse::<4096>(input, profile)
        .err()
        .map(ReaderError::reason)
}
