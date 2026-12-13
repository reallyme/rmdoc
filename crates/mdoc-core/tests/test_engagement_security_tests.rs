// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact suite integers, tag 24 keys and explicitly unverified key-map semantics.

#[path = "support/create_engagement.rs"]
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{
    EngagementCipherSuiteHint, EngagementErrorReason as Reason, EngagementField as Field,
    ErrorReason, IsoEncodingProfile, ReaderError, Tag24ErrorReason, UnverifiedDeviceEngagement,
    WireErrorReason,
};
use support::{TestError, device, reason, security};

#[test]
fn full_signed_suite_extrema_are_retained_without_narrowing() -> Result<(), TestError> {
    for suite in [
        ValueRef::Unsigned(0),
        ValueRef::Unsigned(u64::MAX),
        ValueRef::Negative(0),
        ValueRef::Negative(u64::MAX),
    ] {
        let raw = security(suite, support::KEY)?;
        let input = device("1.0", None, vec![], Some(raw.as_bytes()))?;
        let view = UnverifiedDeviceEngagement::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021,
        )?;
        assert_eq!(
            view.security().cipher_suite_hint(),
            EngagementCipherSuiteHint::Unrecognized
        );
        view.security()
            .cipher_suite_cbor()
            .first()
            .ok_or(TestError::Missing)?;
    }
    Ok(())
}
#[test]
fn tuple_arity_suite_type_and_tag_wrapper_are_enforced() -> Result<(), TestError> {
    for (raw, expected) in [
        (
            b"\xa0".as_slice(),
            reason(Reason::ExpectedArray(Field::Security)),
        ),
        (b"\x81\x01", reason(Reason::SecurityArity)),
        (b"\x83\x01\xf6\x00", reason(Reason::SecurityArity)),
        (b"\x82\xf5\xf6", reason(Reason::ExpectedIntegerSuite)),
        (
            b"\x82\x01\x40",
            Some(ErrorReason::Tag24(Tag24ErrorReason::UnexpectedTag)),
        ),
    ] {
        let input = device("1.0", None, vec![], Some(raw))?;
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Iso2021
            )
            .err()
            .map(ReaderError::reason),
            expected
        );
    }
    Ok(())
}
#[test]
fn embedded_key_requires_one_map_but_does_not_validate_cose_material() -> Result<(), TestError> {
    for key in [b"\xa0".as_slice(), b"\xa1\x23\x41\x01"] {
        let raw = security(ValueRef::Unsigned(1), key)?;
        let input = device("1.0", None, vec![], Some(raw.as_bytes()))?;
        let view = UnverifiedDeviceEngagement::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021,
        )?;
        assert_eq!(view.security().unverified_device_key_cbor(), key);
    }
    for (key, expected) in [
        (
            b"\x80".as_slice(),
            reason(Reason::ExpectedMap(Field::DeviceKey)),
        ),
        (
            b"\xa0\x00",
            Some(ErrorReason::Wire(WireErrorReason::MalformedCbor)),
        ),
        (
            b"\xa2\x01\x02\x01\x02",
            Some(ErrorReason::Wire(WireErrorReason::DuplicateKey)),
        ),
    ] {
        let raw = security(ValueRef::Unsigned(1), key)?;
        let input = device("1.0", None, vec![], Some(raw.as_bytes()))?;
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Iso2021
            )
            .err()
            .map(ReaderError::reason),
            expected
        );
    }
    Ok(())
}
#[test]
fn encoding_profile_applies_to_embedded_key_headers() -> Result<(), TestError> {
    let raw = security(ValueRef::Unsigned(1), b"\xa1\x01\xd9\x00\x18\x40")?;
    let input = device("1.0", None, vec![], Some(raw.as_bytes()))?;
    assert!(
        UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .is_ok()
    );
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    let raw = security(ValueRef::Unsigned(1), b"\xa1\x18\x01\x02")?;
    let input = device("1.0", None, vec![], Some(raw.as_bytes()))?;
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    Ok(())
}
#[test]
fn security_has_an_independent_local_byte_ceiling() -> Result<(), TestError> {
    // Tuple/suite/tag/bstr framing 7 + embedded map/key 99/bstr framing 6.
    const SECURITY_WITH_BLOB_OVERHEAD: usize = 13;
    for total in [16_384_usize, 16_385] {
        let blob = vec![
            0;
            total
                .checked_sub(SECURITY_WITH_BLOB_OVERHEAD)
                .ok_or(TestError::Missing)?
        ];
        let key = support::encoded(&ValueRef::Map(&[support::entry(
            99,
            ValueRef::Bytes(&blob),
        )]))?;
        let raw = security(ValueRef::Unsigned(1), key.as_bytes())?;
        assert_eq!(raw.as_bytes().len(), total);
        let input = device("1.0", None, vec![], Some(raw.as_bytes()))?;
        let result = UnverifiedDeviceEngagement::parse::<131072>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021,
        );
        if total == 16_384 {
            assert_eq!(result?.security().as_encoded().len(), total);
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                Some(ErrorReason::InputTooLarge)
            );
        }
    }
    Ok(())
}
