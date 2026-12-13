// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standards vectors and adversarial properties for the encoded-input boundary.

use codec_base64url::{MAX_BASE64URL_INPUT_LEN, bytes_to_base64url};
use mdoc_core::{ErrorReason, ReaderError, SensitiveBytes, decode_base64url};
use proptest::arbitrary::any;
use proptest::collection;
use proptest::test_runner::Config;
use proptest::{prop_assert, prop_assert_eq, proptest};

const PROPERTY_CASES: u32 = 256;
const PROPERTY_INPUT_LIMIT: usize = 512;

#[test]
fn rfc4648_section10_vectors_decode_without_padding() -> Result<(), ReaderError> {
    let cases: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"Zg", b"f"),
        (b"Zm8", b"fo"),
        (b"Zm9v", b"foo"),
        (b"Zm9vYg", b"foob"),
        (b"Zm9vYmE", b"fooba"),
        (b"Zm9vYmFy", b"foobar"),
        (b"_w", &[255]),
        (b"-_8", &[251, 255]),
    ];
    for (encoded, expected) in cases {
        assert_eq!(decode_base64url::<64>(encoded)?.as_slice(), *expected);
    }
    Ok(())
}

#[test]
fn malformed_and_noncanonical_inputs_fail_with_fixed_reasons() {
    let invalid: &[&[u8]] = &[
        b"A",
        b"AAAAA",
        b"AA==",
        b"AAA=",
        b"AB",
        b"AAB",
        b"/w",
        b"+w",
        b"A A",
        b"AA\n",
        b"AA\r",
        b"AA\0",
        b"AA*",
        &[255, 255],
        "éé".as_bytes(),
    ];
    for input in invalid {
        assert_eq!(
            decode_base64url::<64>(input).err().map(ReaderError::reason),
            Some(ErrorReason::InvalidBase64Url)
        );
    }
}

#[test]
fn decoded_limit_is_enforced_before_taking_output_ownership() -> Result<(), ReaderError> {
    assert!(decode_base64url::<0>(b"")?.is_empty());
    assert_eq!(decode_base64url::<1>(b"Zg")?.as_slice(), b"f");
    assert_eq!(decode_base64url::<2>(b"Zm8")?.as_slice(), b"fo");
    assert_eq!(decode_base64url::<3>(b"Zm9v")?.as_slice(), b"foo");
    for error in [
        decode_base64url::<0>(b"Zg").err(),
        decode_base64url::<1>(b"Zm8").err(),
        decode_base64url::<2>(b"Zm9v").err(),
    ] {
        assert_eq!(
            error.map(ReaderError::reason),
            Some(ErrorReason::InputTooLarge)
        );
    }
    Ok(())
}

#[test]
fn codec_global_limit_is_checked_even_with_a_large_logical_limit() -> Result<(), ReaderError> {
    let length = MAX_BASE64URL_INPUT_LEN
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let oversized = vec![b'A'; length];
    assert_eq!(
        decode_base64url::<{ usize::MAX }>(&oversized)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

proptest! {
    #![proptest_config(Config::with_cases(PROPERTY_CASES))]

    #[test]
    fn arbitrary_bytes_survive_bounded_transport_decoding(
        bytes in collection::vec(any::<u8>(), 0..=PROPERTY_INPUT_LIMIT)
    ) {
        let encoded = bytes_to_base64url(&bytes);
        let decoded = decode_base64url::<PROPERTY_INPUT_LIMIT>(encoded.as_bytes())?;
        prop_assert_eq!(decoded.as_slice(), bytes.as_slice());
    }

    #[test]
    fn every_input_range_agrees_with_the_original_owner(
        bytes in collection::vec(any::<u8>(), 0..=PROPERTY_INPUT_LIMIT),
        offset in any::<usize>(),
        length in any::<usize>()
    ) {
        let owner = SensitiveBytes::<PROPERTY_INPUT_LIMIT>::copy_from_slice(&bytes)?;
        match offset.checked_add(length) {
            None => prop_assert_eq!(owner.range(offset, length).err().map(ReaderError::reason), Some(ErrorReason::LengthOverflow)),
            Some(end) => match bytes.get(offset..end) {
                Some(expected) => prop_assert_eq!(owner.range(offset, length)?, expected),
                None => prop_assert_eq!(owner.range(offset, length).err().map(ReaderError::reason), Some(ErrorReason::InvalidByteRange)),
            },
        }
    }

    #[test]
    fn arbitrary_transport_input_is_bounded_and_preserved_when_accepted(
        input in collection::vec(any::<u8>(), 0..=PROPERTY_INPUT_LIMIT)
    ) {
        if let Ok(decoded) = decode_base64url::<PROPERTY_INPUT_LIMIT>(&input) {
            prop_assert!(decoded.len() <= PROPERTY_INPUT_LIMIT);
            let canonical = bytes_to_base64url(decoded.as_slice());
            prop_assert_eq!(canonical.as_bytes(), input.as_slice());
        }
    }
}
