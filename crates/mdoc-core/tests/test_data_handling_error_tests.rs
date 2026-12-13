// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Complete integer-domain and privacy regressions for peer-reported codes.

use mdoc_core::{
    DataHandlingErrorCode, DataHandlingErrorKind, ErrorReason, IsoEncodingProfile, ReaderError,
    ResponseErrorReason, WireErrorReason,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use zeroize::ZeroizeOnDrop;
assert_impl_all!(DataHandlingErrorCode<'static>:ZeroizeOnDrop);
assert_not_impl_any!(DataHandlingErrorCode<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn full_integer_arguments_keep_zero_reserved_and_negative_reports_distinct()
-> Result<(), ReaderError> {
    for (input, kind, argument) in [
        (&b"\x00"[..], DataHandlingErrorKind::NotReturned, 0),
        (&b"\x01"[..], DataHandlingErrorKind::Reserved, 1),
        (
            &b"\x1b\xff\xff\xff\xff\xff\xff\xff\xff"[..],
            DataHandlingErrorKind::Reserved,
            u64::MAX,
        ),
        (&b"\x20"[..], DataHandlingErrorKind::ApplicationSpecific, 0),
        (
            &b"\x3b\xff\xff\xff\xff\xff\xff\xff\xff"[..],
            DataHandlingErrorKind::ApplicationSpecific,
            u64::MAX,
        ),
    ] {
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let code = DataHandlingErrorCode::parse::<9>(input, profile)?;
            assert_eq!(code.kind(), kind);
            assert_eq!(code.cbor_argument(), argument);
            assert_eq!(code.as_encoded(), input);
            assert_eq!(code.as_encoded().as_ptr(), input.as_ptr());
            assert_eq!(format!("{code:?}"), "DataHandlingErrorCode(REDACTED)");
        }
    }
    Ok(())
}

#[test]
fn noninteger_codes_do_not_enter_the_report_domain() {
    for input in [
        &b"\xf4"[..],
        b"\xf6",
        b"\x60",
        b"\x40",
        b"\x80",
        b"\xa0",
        b"\xc2\x41\x01",
        b"\xf9\x00\x00",
    ] {
        assert_eq!(
            failure(input),
            Some(ErrorReason::ResponseErrors(
                ResponseErrorReason::ExpectedErrorCodeInteger
            ))
        );
    }
}
#[test]
fn minimal_encoding_complete_consumption_and_caller_caps_apply() {
    for input in [&b"\x18\x00"[..], b"\x38\x00"] {
        assert_eq!(
            failure(input),
            Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
        );
    }
    for input in [&b"\x00\x00"[..], b"\x1b\xff"] {
        assert_eq!(
            failure(input),
            Some(ErrorReason::Wire(WireErrorReason::MalformedCbor))
        );
    }
    assert_eq!(
        DataHandlingErrorCode::parse::<8>(
            b"\x1b\xff\xff\xff\xff\xff\xff\xff\xff",
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
}
fn failure(input: &[u8]) -> Option<ErrorReason> {
    DataHandlingErrorCode::parse::<9>(input, IsoEncodingProfile::Iso2021)
        .err()
        .map(ReaderError::reason)
}
