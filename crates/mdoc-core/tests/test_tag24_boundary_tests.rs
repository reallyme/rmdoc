// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared ceiling, opaque payload and borrowed receipt lifetime boundaries.

use mdoc_core::{
    ErrorReason, MAX_TAG24_ENCODED_BYTES, ReaderError, SensitiveBytes, Tag24Bytes, Tag24ErrorReason,
};

#[test]
fn caller_cannot_raise_the_shared_codec_hard_ceiling() -> Result<(), ReaderError> {
    let payload_length = MAX_TAG24_ENCODED_BYTES
        .checked_sub(7)
        .ok_or(ErrorReason::LengthOverflow)?;
    let mut input = vec![0xd8, 24, 0x5a];
    let length = u32::try_from(payload_length).map_err(|_| ErrorReason::LengthOverflow)?;
    input.extend_from_slice(&length.to_be_bytes());
    input.resize(MAX_TAG24_ENCODED_BYTES, 0);
    let wrapper = Tag24Bytes::parse::<{ usize::MAX }>(&input)?;
    assert_eq!(wrapper.as_encoded().len(), MAX_TAG24_ENCODED_BYTES);
    assert_eq!(wrapper.as_payload().len(), payload_length);
    wrapper.require_preferred_headers()?;
    drop(wrapper);
    input.push(0);
    assert_eq!(
        Tag24Bytes::parse::<{ usize::MAX }>(&input)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

#[test]
fn payload_remains_opaque_even_when_it_contains_duplicates_or_deep_invalid_nesting()
-> Result<(), ReaderError> {
    for input in [
        &[0xd8, 24, 0x45, 0xa2, 1, 0, 1, 0][..],
        &[0xd8, 24, 0x43, 0x81, 0x81, 0x81][..],
        &[0xd8, 24, 0x42, 0x61, 0xff][..],
        &[0xd8, 24, 0x43, 0xf9, 0x7c, 0][..],
    ] {
        let wrapped = Tag24Bytes::parse::<64>(input)?;
        wrapped.require_preferred_headers()?;
        assert_eq!(wrapped.as_encoded(), input);
        assert_eq!(wrapped.as_payload(), &input[3..]);
    }
    Ok(())
}

#[test]
fn returned_spans_outlive_a_temporary_receipt_but_not_the_owner() -> Result<(), ReaderError> {
    let owner = SensitiveBytes::<16>::copy_from_slice(&[0xd9, 0, 24, 0x58, 1, 0])?;
    let (encoded, payload) = {
        let wrapper = Tag24Bytes::parse::<16>(owner.as_slice())?;
        (wrapper.as_encoded(), wrapper.as_payload())
    };
    assert_eq!(encoded.as_ptr(), owner.as_slice().as_ptr());
    assert_eq!(payload.as_ptr(), owner.as_slice()[5..].as_ptr());
    assert_eq!(payload, &[0]);
    Ok(())
}

#[test]
fn malformed_simple_headers_are_typed_input_failures() {
    for input in [&[0xf8, 0][..], &[0xf8, 31][..]] {
        assert_eq!(
            Tag24Bytes::parse::<16>(input)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Tag24(Tag24ErrorReason::InvalidHeader))
        );
    }
    let error = ReaderError::from(Tag24ErrorReason::InvalidHeader);
    assert_eq!(
        error.to_string(),
        "reader CBOR wrapper failed: invalid reader CBOR wrapper header"
    );
}
