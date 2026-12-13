// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! MSO wire hardening keeps generic malformed/limit failures distinct.

#[path = "support/create_mso.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, MAX_MSO_ENCODED_BYTES, ReaderError, Tag24ErrorReason,
    UnverifiedMso, WireErrorReason,
};
use support::{TestError, mso, wrap};

#[test]
fn exact_local_mso_cap_and_one_over_precede_nested_processing() -> Result<(), TestError> {
    // The fixed synthetic six-field fixture and one RFU byte string consume
    // 254 wrapper/map/header bytes at this length; no ISO size is implied.
    const FULL_PADDING: usize = 261_890;
    for length in [
        FULL_PADDING,
        FULL_PADDING
            .checked_add(1)
            .ok_or(ReaderError::new(ErrorReason::LengthOverflow))?,
    ] {
        let bytes = vec![0; length];
        let input = mso(
            "1.0",
            "SHA-256",
            &[0; 32],
            "doc",
            None,
            Some(MapEntry::new(
                ValueRef::Text("future"),
                ValueRef::Bytes(&bytes),
            )),
        )?;
        let result =
            UnverifiedMso::parse::<524288>(input.as_bytes(), IsoEncodingProfile::Edition2Draft);
        if length == FULL_PADDING {
            assert_eq!(input.as_bytes().len(), MAX_MSO_ENCODED_BYTES);
            assert_eq!(result?.as_encoded().len(), MAX_MSO_ENCODED_BYTES);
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
fn duplicates_nonminimal_headers_invalid_text_and_truncation_reject() -> Result<(), TestError> {
    let input = mso("1.0", "SHA-256", &[0; 32], "doc", None, None)?;
    let view = UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let mut duplicate = view.as_payload().to_vec();
    duplicate[0] = 0xa7;
    duplicate.extend_from_slice(b"\x67docType\x63doc");
    let duplicate = wrap(&duplicate)?;
    assert_eq!(
        failure(duplicate.as_bytes()),
        Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
    );
    let mut wide = vec![0xb8, 6];
    wide.extend_from_slice(&view.as_payload()[1..]);
    let wide = wrap(&wide)?;
    assert_eq!(
        failure(wide.as_bytes()),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    let invalid = wrap(b"\xa1\x61\xff\xf6")?;
    assert_eq!(
        failure(invalid.as_bytes()),
        Some(ErrorReason::Wire(WireErrorReason::InvalidText))
    );
    let end = input
        .as_bytes()
        .len()
        .checked_sub(1)
        .ok_or(ReaderError::new(ErrorReason::LengthOverflow))?;
    assert_eq!(
        failure(&input.as_bytes()[..end]),
        Some(ErrorReason::Tag24(Tag24ErrorReason::Truncated))
    );
    assert_eq!(
        UnverifiedMso::parse::<1>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
fn failure(input: &[u8]) -> Option<ErrorReason> {
    UnverifiedMso::parse::<262144>(input, IsoEncodingProfile::Iso2021)
        .err()
        .map(ReaderError::reason)
}
