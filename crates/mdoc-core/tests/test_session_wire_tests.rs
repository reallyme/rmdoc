// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact proximity wire metadata, status/data relationships and protected borrows.

use codec_cbor::general::{CborError, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, ReaderError, SensitiveBytes, SessionData, SessionStatus,
    SessionStatusKind, SessionWireErrorReason, WireErrorReason,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use thiserror::Error;

assert_not_impl_any!(SessionData<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(SessionStatus: Clone, Copy, core::fmt::Display);
assert_impl_all!(SessionStatus: zeroize::Zeroize, zeroize::ZeroizeOnDrop);

#[derive(Debug, Error)]
enum TestError {
    #[error("reader session test failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic session encoding failed")]
    Codec(#[from] CborError),
}

fn reason(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    SessionData::parse::<4096>(input, profile)
        .err()
        .map(ReaderError::reason)
}

#[test]
fn known_session_termination_wire_and_encrypted_data_keep_original_spans() -> Result<(), ReaderError>
{
    // Fixed unsorted SessionData: status 20 precedes opaque data, permitted by table 20.
    const INPUT: &[u8] = b"\xa2\x66status\x14\x64data\x43\xff\x00\x81";
    const BELOW: usize = match INPUT.len().checked_sub(1) {
        Some(value) => value,
        None => 0,
    };
    let owner = SensitiveBytes::<64>::copy_from_slice(INPUT)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = SessionData::parse::<{ INPUT.len() }>(owner.as_slice(), profile)?;
        assert_eq!(view.profile(), profile);
        assert_eq!(view.as_encoded().as_ptr(), owner.as_slice().as_ptr());
        assert_eq!(view.encrypted_data(), Some(&[0xff, 0, 0x81][..]));
        let data = view
            .encrypted_data()
            .ok_or(SessionWireErrorReason::InvalidData)?;
        let start = INPUT
            .len()
            .checked_sub(data.len())
            .ok_or(ErrorReason::LengthOverflow)?;
        assert_eq!(data.as_ptr(), owner.as_slice()[start..].as_ptr());
        let status = view
            .status()
            .ok_or(ReaderError::from(SessionWireErrorReason::InvalidStatus))?;
        assert_eq!(status.code(), 20);
        assert_eq!(status.kind(), SessionStatusKind::SessionTermination);
        assert_eq!(reason(INPUT, profile), None);
    }
    assert_eq!(
        SessionData::parse::<BELOW>(INPUT, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

#[test]
fn absence_empty_bytes_and_empty_map_remain_distinct() -> Result<(), ReaderError> {
    let empty = SessionData::parse::<32>(&[0xa0], IsoEncodingProfile::Iso2021)?;
    assert!(empty.encrypted_data().is_none());
    assert!(empty.status().is_none());
    let present = SessionData::parse::<32>(b"\xa1\x64data\x40", IsoEncodingProfile::Iso2021)?;
    assert_eq!(present.encrypted_data(), Some(&[][..]));
    assert!(present.status().is_none());
    let data = {
        let view = SessionData::parse::<32>(b"\xa1\x64data\x41\xff", IsoEncodingProfile::Iso2021)?;
        view.encrypted_data()
    };
    assert_eq!(data, Some(&[0xff][..]));
    Ok(())
}

#[test]
fn encryption_and_cbor_error_codes_forbid_data_presence_including_empty() -> Result<(), TestError> {
    for (code, expected) in [
        (10, SessionStatusKind::SessionEncryptionError),
        (11, SessionStatusKind::CborDecodingError),
    ] {
        let fields = [MapEntry::new(
            ValueRef::Text("status"),
            ValueRef::Unsigned(code),
        )];
        let encoded = encode(
            &ValueRef::Map(&fields),
            Profile::preferred(),
            Limits::default(),
        )?;
        let parsed = SessionData::parse::<4096>(encoded.as_bytes(), IsoEncodingProfile::Iso2021)?;
        assert_eq!(
            parsed
                .status()
                .ok_or(ReaderError::from(SessionWireErrorReason::InvalidStatus))?
                .kind(),
            expected
        );
        for bytes in [&[][..], &[0xff][..]] {
            let fields = [
                MapEntry::new(ValueRef::Text("data"), ValueRef::Bytes(bytes)),
                MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(code)),
            ];
            let encoded = encode(
                &ValueRef::Map(&fields),
                Profile::preferred(),
                Limits::default(),
            )?;
            for profile in [
                IsoEncodingProfile::Iso2021,
                IsoEncodingProfile::Edition2Draft,
            ] {
                assert_eq!(
                    reason(encoded.as_bytes(), profile),
                    Some(ErrorReason::SessionWire(
                        SessionWireErrorReason::DataWithErrorStatus
                    ))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn full_width_unrecognized_statuses_do_not_become_success_or_known_termination()
-> Result<(), TestError> {
    for code in [0, 1, 9, 12, 19, 21, 4_294_967_296, u64::MAX] {
        let fields = [MapEntry::new(
            ValueRef::Text("status"),
            ValueRef::Unsigned(code),
        )];
        let encoded = encode(
            &ValueRef::Map(&fields),
            Profile::preferred(),
            Limits::default(),
        )?;
        let parsed = SessionData::parse::<4096>(encoded.as_bytes(), IsoEncodingProfile::Iso2021)?;
        let status = parsed
            .status()
            .ok_or(ReaderError::from(SessionWireErrorReason::InvalidStatus))?;
        assert_eq!(status.code(), code);
        assert_eq!(status.kind(), SessionStatusKind::Unrecognized);
    }
    Ok(())
}

#[test]
fn schema_type_and_encoding_failures_are_fixed() {
    for (input, expected) in [
        (
            &[0][..],
            ErrorReason::SessionWire(SessionWireErrorReason::ExpectedMap),
        ),
        (
            &[0xa1, 0, 0][..],
            ErrorReason::SessionWire(SessionWireErrorReason::ExpectedTextKey),
        ),
        (
            b"\xa1\x64data\xf6".as_slice(),
            ErrorReason::SessionWire(SessionWireErrorReason::InvalidData),
        ),
        (
            b"\xa1\x66status\x20".as_slice(),
            ErrorReason::SessionWire(SessionWireErrorReason::InvalidStatus),
        ),
        (
            b"\xa1\x66status\xf6".as_slice(),
            ErrorReason::SessionWire(SessionWireErrorReason::InvalidStatus),
        ),
        (
            b"\xa1\x66status\xc1\x00".as_slice(),
            ErrorReason::SessionWire(SessionWireErrorReason::InvalidStatus),
        ),
        (
            b"\xa1\x64data\x61x".as_slice(),
            ErrorReason::SessionWire(SessionWireErrorReason::InvalidData),
        ),
        (
            b"\xa1\x66status\x18\x0a".as_slice(),
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            &[0xbf, 0xff][..],
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            b"\xa2\x66status\x0a\x66status\x14".as_slice(),
            ErrorReason::Wire(WireErrorReason::DuplicateKey),
        ),
        (
            &[0xa0, 0][..],
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
        (
            &[0xa1, 0x61, 0xff, 0][..],
            ErrorReason::Wire(WireErrorReason::InvalidText),
        ),
    ] {
        assert_eq!(reason(input, IsoEncodingProfile::Iso2021), Some(expected));
    }
}

#[test]
fn draft_rfu_is_validated_ignored_and_kept_in_the_original_encoding() -> Result<(), ReaderError> {
    let input = b"\xa1\x61x\x81\x00";
    assert_eq!(
        reason(input, IsoEncodingProfile::Iso2021),
        Some(ErrorReason::SessionWire(
            SessionWireErrorReason::UnexpectedField
        ))
    );
    let parsed = SessionData::parse::<32>(input, IsoEncodingProfile::Edition2Draft)?;
    assert_eq!(parsed.as_encoded(), input);
    assert!(parsed.status().is_none());
    assert!(parsed.encrypted_data().is_none());
    assert_eq!(
        reason(b"\xa1\x61x\x61\xff", IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Wire(WireErrorReason::InvalidText))
    );
    Ok(())
}

#[test]
fn diagnostics_and_failure_values_do_not_retain_or_print_data() -> Result<(), ReaderError> {
    let input = b"\xa2\x64data\x50sensitive-value!\x66status\x14";
    let parsed = SessionData::parse::<64>(input, IsoEncodingProfile::Iso2021)?;
    assert_eq!(format!("{parsed:?}"), "SessionData(REDACTED)");
    assert_eq!(
        format!("{:?}", parsed.status()),
        "Some(SessionStatus(REDACTED))"
    );
    for reason in [
        SessionWireErrorReason::ExpectedMap,
        SessionWireErrorReason::ExpectedTextKey,
        SessionWireErrorReason::UnexpectedField,
        SessionWireErrorReason::InvalidData,
        SessionWireErrorReason::InvalidStatus,
        SessionWireErrorReason::DataWithErrorStatus,
    ] {
        let error = ReaderError::from(reason);
        assert_eq!(error.reason(), ErrorReason::SessionWire(reason));
        assert!(!error.to_string().contains("sensitive-value!"));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn arbitrary_status_and_ciphertext_obey_independent_exclusion(code in any::<u64>(), bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let fields = [MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(code)), MapEntry::new(ValueRef::Text("data"), ValueRef::Bytes(&bytes))];
        let encoded = encode(&ValueRef::Map(&fields), Profile::preferred(), Limits::default())?;
        let result = SessionData::parse::<4096>(encoded.as_bytes(), IsoEncodingProfile::Iso2021);
        if code == 10 || code == 11 {
            prop_assert_eq!(result.err().map(ReaderError::reason), Some(ErrorReason::SessionWire(SessionWireErrorReason::DataWithErrorStatus)));
        } else {
            let parsed = result?;
            prop_assert_eq!(parsed.encrypted_data(), Some(bytes.as_slice()));
            prop_assert_eq!(parsed.status().map(SessionStatus::code), Some(code));
        }
    }
}
