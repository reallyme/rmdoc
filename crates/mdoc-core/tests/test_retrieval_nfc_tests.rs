// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact retrieval nfc wire boundary regressions.

#[path = "support/create_retrieval.rs"]
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{
    DeviceRetrievalMethods, IsoEncodingProfile, ReaderError, RetrievalErrorReason as Reason,
    RetrievalField, RetrievalOptions,
};
use support::{TestError, entry, nfc, one, reason};

#[test]
fn command_and_response_bounds_are_inclusive_and_independent() -> Result<(), TestError> {
    for command in [255, 256, 65_535] {
        for response in [256, 65_535, 65_536] {
            let input = nfc(command, response)?;
            for profile in [
                IsoEncodingProfile::Iso2021,
                IsoEncodingProfile::Edition2Draft,
            ] {
                let view = DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), profile)?;
                let method = view.methods()?.next().ok_or(TestError::Missing)??;
                let RetrievalOptions::Nfc(options) = method.options() else {
                    return Err(TestError::Missing);
                };
                assert_eq!(u64::from(options.max_command_data_bytes()), command);
                assert_eq!(u64::from(options.max_response_data_bytes()), response);
                assert_eq!(
                    options.as_encoded().as_ptr(),
                    method.options_cbor().as_ptr()
                );
            }
        }
    }
    Ok(())
}
#[test]
fn command_and_response_invalid_extrema_do_not_truncate() -> Result<(), TestError> {
    for (command, response, expected) in [
        (0, 256, Reason::InvalidCommandLimit),
        (254, 256, Reason::InvalidCommandLimit),
        (65_536, 256, Reason::InvalidCommandLimit),
        (u64::MAX, 256, Reason::InvalidCommandLimit),
        (255, 0, Reason::InvalidResponseLimit),
        (255, 255, Reason::InvalidResponseLimit),
        (255, 65_537, Reason::InvalidResponseLimit),
        (255, u64::MAX, Reason::InvalidResponseLimit),
    ] {
        let input = nfc(command, response)?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(expected)
        );
    }
    Ok(())
}
#[test]
fn fields_are_required_typed_and_closed() -> Result<(), TestError> {
    for (options, expected) in [
        (ValueRef::Null, Reason::ExpectedMap),
        (
            ValueRef::Map(&[]),
            Reason::MissingOption(RetrievalField::CommandLimit),
        ),
        (
            ValueRef::Map(&[entry(0, ValueRef::Unsigned(255))]),
            Reason::MissingOption(RetrievalField::ResponseLimit),
        ),
        (
            ValueRef::Map(&[entry(0, ValueRef::Negative(0))]),
            Reason::ExpectedUnsigned(RetrievalField::CommandLimit),
        ),
        (
            ValueRef::Map(&[
                entry(0, ValueRef::Unsigned(255)),
                entry(1, ValueRef::Bool(true)),
            ]),
            Reason::ExpectedUnsigned(RetrievalField::ResponseLimit),
        ),
        (
            ValueRef::Map(&[entry(99, ValueRef::Null)]),
            Reason::UnexpectedOption,
        ),
    ] {
        let input = one(1, 1, options)?;
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(expected)
        );
    }
    Ok(())
}
