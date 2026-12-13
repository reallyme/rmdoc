// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent received-wrapper, resource, privacy and encoding-profile regressions.

use mdoc_core::{ErrorReason, ReaderError, SensitiveBytes, Tag24Bytes, Tag24ErrorReason};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::{assert_impl_all, assert_not_impl_any};

assert_impl_all!(Tag24Bytes<'static>: Send, Sync);
assert_not_impl_any!(Tag24Bytes<'static>: Clone, Copy, core::fmt::Display);

fn failure<T>(result: Result<T, ReaderError>) -> Option<ErrorReason> {
    result.err().map(ReaderError::reason)
}

fn reject(input: &[u8], reason: Tag24ErrorReason) {
    assert_eq!(
        failure(Tag24Bytes::parse::<1024>(input)),
        Some(ErrorReason::Tag24(reason))
    );
}

#[test]
fn exact_wrapper_and_payload_borrow_the_protected_owner() -> Result<(), ReaderError> {
    // Tag 24 with an encoded one-entry map; both returned spans must be received bytes.
    let owner = SensitiveBytes::<16>::copy_from_slice(&[0xd8, 0x18, 0x43, 0xa1, 0x01, 0x02])?;
    let view = Tag24Bytes::parse::<16>(owner.as_slice())?;
    assert_eq!(view.as_encoded(), owner.as_slice());
    assert_eq!(view.as_encoded().as_ptr(), owner.as_slice().as_ptr());
    assert_eq!(view.as_payload(), &[0xa1, 0x01, 0x02]);
    assert_eq!(view.as_payload().as_ptr(), owner.as_slice()[3..].as_ptr());
    view.require_preferred_headers()?;
    assert_eq!(format!("{view:?}"), "Tag24Bytes(REDACTED)");
    Ok(())
}

#[test]
fn framing_does_not_claim_embedded_cbor_validity() -> Result<(), ReaderError> {
    for input in [
        &[0xd8, 0x18, 0x40][..],             // No embedded item.
        &[0xd8, 0x18, 0x41, 0xff][..],       // Standalone break is invalid embedded CBOR.
        &[0xd8, 0x18, 0x42, 0x00, 0x01][..], // Two items, not one.
    ] {
        let value = Tag24Bytes::parse::<16>(input)?;
        value.require_preferred_headers()?;
        assert_eq!(value.as_encoded(), input);
    }
    Ok(())
}

#[test]
fn every_tag_argument_width_is_retained_without_normalization() -> Result<(), ReaderError> {
    for tag in [
        &[0xd8, 0x18][..],
        &[0xd9, 0, 0x18][..],
        &[0xda, 0, 0, 0, 0x18][..],
        &[0xdb, 0, 0, 0, 0, 0, 0, 0, 0x18][..],
    ] {
        let mut input = tag.to_vec();
        input.extend_from_slice(&[0x41, 0x01]);
        let parsed = Tag24Bytes::parse::<16>(&input)?;
        assert_eq!(parsed.as_encoded(), input);
        assert_eq!(parsed.as_payload(), &[1]);
        let expected = if tag.len() == 2 {
            None
        } else {
            Some(ErrorReason::Tag24(Tag24ErrorReason::NonPreferredHeader))
        };
        assert_eq!(failure(parsed.require_preferred_headers()), expected);
    }
    Ok(())
}

#[test]
fn every_length_argument_width_is_retained_and_checked_separately() -> Result<(), ReaderError> {
    for length in [
        &[0x41][..],
        &[0x58, 1][..],
        &[0x59, 0, 1][..],
        &[0x5a, 0, 0, 0, 1][..],
        &[0x5b, 0, 0, 0, 0, 0, 0, 0, 1][..],
    ] {
        let mut input = vec![0xd8, 0x18];
        input.extend_from_slice(length);
        input.push(0x01);
        let parsed = Tag24Bytes::parse::<16>(&input)?;
        assert_eq!(parsed.as_encoded(), input);
        assert_eq!(parsed.as_payload(), &[1]);
        assert_eq!(
            parsed.require_preferred_headers().is_ok(),
            length.len() == 1
        );
    }
    Ok(())
}

#[test]
fn preferred_length_transition_boundaries_are_accepted() -> Result<(), ReaderError> {
    for (length, header) in [
        (0, &[0x40][..]),
        (23, &[0x57][..]),
        (24, &[0x58, 24][..]),
        (255, &[0x58, 255][..]),
        (256, &[0x59, 1, 0][..]),
        (65_535, &[0x59, 255, 255][..]),
        (65_536, &[0x5a, 0, 1, 0, 0][..]),
    ] {
        let mut input = vec![0xd8, 0x18];
        input.extend_from_slice(header);
        let full_length = input
            .len()
            .checked_add(length)
            .ok_or(ErrorReason::LengthOverflow)?;
        input.resize(full_length, 0x01);
        let parsed = Tag24Bytes::parse::<131_072>(&input)?;
        assert_eq!(parsed.as_payload().len(), length);
        assert_eq!(parsed.as_encoded(), input);
        parsed.require_preferred_headers()?;
    }
    Ok(())
}

#[test]
fn exact_local_limit_accepts_and_over_limit_precedes_syntax() -> Result<(), ReaderError> {
    let input = [0xd8, 0x18, 0x41, 0x00];
    Tag24Bytes::parse::<4>(&input)?;
    assert_eq!(
        failure(Tag24Bytes::parse::<3>(&input)),
        Some(ErrorReason::InputTooLarge)
    );
    assert_eq!(
        failure(Tag24Bytes::parse::<0>(&input)),
        Some(ErrorReason::InputTooLarge)
    );
    assert_eq!(
        failure(Tag24Bytes::parse::<0>(&[])),
        Some(ErrorReason::Tag24(Tag24ErrorReason::Truncated))
    );
    Ok(())
}

#[test]
fn wrong_tags_and_non_byte_string_payload_types_are_rejected() {
    for input in [
        &[0x00][..],
        &[0xc0, 0x40][..],
        &[0xd8, 0x17, 0x40][..],
        &[0xd8, 0x19, 0x40][..],
        &[0xd9, 0x01, 0x18, 0x40][..],
    ] {
        reject(input, Tag24ErrorReason::UnexpectedTag);
    }
    for item in [0x00, 0x20, 0x60, 0x80, 0xa0, 0xc0, 0xf6] {
        reject(&[0xd8, 0x18, item], Tag24ErrorReason::ExpectedByteString);
    }
}

#[test]
fn reserved_and_indefinite_arguments_are_rejected_in_both_headers() {
    for tag in [0xdc, 0xdd, 0xde] {
        reject(&[tag], Tag24ErrorReason::ReservedArgument);
    }
    for bytes in [0x5c, 0x5d, 0x5e] {
        reject(&[0xd8, 0x18, bytes], Tag24ErrorReason::ReservedArgument);
    }
    reject(&[0xdf], Tag24ErrorReason::IndefiniteLength);
    reject(
        &[0xd8, 0x18, 0x5f, 0x41, 0, 0xff],
        Tag24ErrorReason::IndefiniteLength,
    );
}

#[test]
fn every_truncated_position_of_extended_headers_is_rejected() {
    // Wide tag 24 and wide length 1 exercise every argument byte boundary.
    let input = [
        0xdb, 0, 0, 0, 0, 0, 0, 0, 24, 0x5b, 0, 0, 0, 0, 0, 0, 0, 1, 0,
    ];
    for end in 0..input.len() {
        reject(&input[..end], Tag24ErrorReason::Truncated);
    }
    for input in [
        &[0xd8][..],
        &[0xd9, 0][..],
        &[0xda, 0, 0][..],
        &[0xd8, 24, 0x58][..],
        &[0xd8, 24, 0x59, 0][..],
        &[0xd8, 24, 0x5a, 0, 0, 0][..],
    ] {
        reject(input, Tag24ErrorReason::Truncated);
    }
}

#[test]
fn trailing_data_and_impossible_declared_lengths_are_rejected() {
    reject(&[0xd8, 24, 0x40, 0x00], Tag24ErrorReason::TrailingData);
    reject(
        &[0xd8, 24, 0x41, 0x00, 0x00],
        Tag24ErrorReason::TrailingData,
    );
    let input = [0xd8, 24, 0x5b, 255, 255, 255, 255, 255, 255, 255, 255];
    assert_eq!(
        failure(Tag24Bytes::parse::<1024>(&input)),
        Some(ErrorReason::Tag24(Tag24ErrorReason::Truncated))
    );
    reject(&[0xd8, 24, 0x5a, 0, 1, 0, 0], Tag24ErrorReason::Truncated);
}

#[test]
fn failure_values_are_fixed_and_never_retain_sensitive_input() {
    for (reason, message) in [
        (
            Tag24ErrorReason::UnexpectedTag,
            "expected reader CBOR tag 24",
        ),
        (
            Tag24ErrorReason::ExpectedByteString,
            "expected reader CBOR byte string",
        ),
        (Tag24ErrorReason::Truncated, "truncated reader CBOR wrapper"),
        (
            Tag24ErrorReason::IndefiniteLength,
            "indefinite reader CBOR wrapper",
        ),
        (
            Tag24ErrorReason::ReservedArgument,
            "reserved reader CBOR argument",
        ),
        (Tag24ErrorReason::TrailingData, "trailing reader CBOR data"),
        (
            Tag24ErrorReason::ProviderContract,
            "reader CBOR provider contract failed",
        ),
        (
            Tag24ErrorReason::NonPreferredHeader,
            "non-preferred reader CBOR wrapper header",
        ),
    ] {
        let error = ReaderError::from(reason);
        assert_eq!(error.reason(), ErrorReason::Tag24(reason));
        assert_eq!(
            error.to_string(),
            format!("reader CBOR wrapper failed: {message}")
        );
    }
    assert_eq!(
        core::mem::size_of::<ReaderError>(),
        core::mem::size_of::<ErrorReason>()
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn independent_synthetic_wrapper_contents_are_exact(payload in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut input = vec![0xd8, 24, 0x59];
        let length = u16::try_from(payload.len()).map_err(|_| ErrorReason::LengthOverflow)?;
        input.extend_from_slice(&length.to_be_bytes());
        input.extend_from_slice(&payload);
        let parsed = Tag24Bytes::parse::<1024>(&input)?;
        prop_assert_eq!(parsed.as_payload(), payload.as_slice());
        prop_assert_eq!(parsed.as_encoded(), input.as_slice());
        prop_assert_eq!(parsed.require_preferred_headers().is_ok(), payload.len() >= 256);
    }
}
