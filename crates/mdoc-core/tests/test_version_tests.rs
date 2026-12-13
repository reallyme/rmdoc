// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent version boundaries and numeric comparison regressions.

use core::cmp::Ordering;

use mdoc_core::{
    ErrorReason, MAX_VERSION_TEXT_BYTES, ProtocolVersion, ReaderError, VersionErrorReason,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::{assert_impl_all, assert_not_impl_any};

assert_impl_all!(ProtocolVersion<'static>: Clone, Copy, Send, Sync);
assert_not_impl_any!(ProtocolVersion<'static>: core::fmt::Display);

fn failure<T>(result: Result<T, ReaderError>) -> Option<ErrorReason> {
    result.err().map(ReaderError::reason)
}

#[test]
fn exact_text_is_borrowed_and_diagnostics_are_redacted() -> Result<(), ReaderError> {
    let input = String::from("0001.0023456789");
    let version = ProtocolVersion::parse(&input)?;
    assert_eq!(version.as_str(), input);
    assert_eq!(version.as_str().as_ptr(), input.as_ptr());
    assert_eq!(version.major_digits(), "1");
    assert_eq!(version.minor_digits(), "23456789");
    assert_eq!(format!("{version:?}"), "ProtocolVersion(REDACTED)");
    Ok(())
}

#[test]
fn invalid_lexical_inputs_return_one_fixed_syntax_reason() {
    for input in [
        "", "1", ".", ".0", "1.", "1.0.0", "v1.0", "+1.0", "1.-1", "1.0-beta", " 1.0", "1.0 ",
        "1.0\n", "1.\t0", "1\0.0", "1_0.0", "1e0.0", "１.0", "1.٠", "1。0", "é.0",
    ] {
        assert_eq!(
            failure(ProtocolVersion::parse(input)),
            Some(ErrorReason::Version(VersionErrorReason::InvalidSyntax))
        );
    }
}

#[test]
fn local_byte_limit_is_checked_without_a_numeric_minor_ceiling() -> Result<(), ReaderError> {
    let digits = MAX_VERSION_TEXT_BYTES
        .checked_sub(2)
        .ok_or(ErrorReason::LengthOverflow)?;
    let exact = format!("1.{}", "9".repeat(digits));
    let version = ProtocolVersion::parse(&exact)?;
    version.ensure_supported_major()?;
    assert_eq!(version.as_str().len(), MAX_VERSION_TEXT_BYTES);
    assert_eq!(version.minor_digits().len(), digits);
    let over = format!("{exact}0");
    assert_eq!(
        failure(ProtocolVersion::parse(&over)),
        Some(ErrorReason::Version(VersionErrorReason::TextTooLong))
    );
    let multibyte = "é".repeat(MAX_VERSION_TEXT_BYTES);
    assert_eq!(
        failure(ProtocolVersion::parse(&multibyte)),
        Some(ErrorReason::Version(VersionErrorReason::TextTooLong))
    );
    Ok(())
}

#[test]
fn leading_zeroes_are_local_lexical_policy_and_never_rewrite_input() -> Result<(), ReaderError> {
    for input in ["1.0", "01.00", "0001.000000"] {
        let value = ProtocolVersion::parse(input)?;
        assert_eq!(value.as_str(), input);
        assert_eq!(value.major_digits(), "1");
        assert_eq!(value.minor_digits(), "0");
        value.ensure_supported_major()?;
    }
    let zero = ProtocolVersion::parse("000.000")?;
    assert_eq!(zero.major_digits(), "0");
    assert_eq!(zero.minor_digits(), "0");
    assert_eq!(
        failure(zero.ensure_supported_major()),
        Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor))
    );
    Ok(())
}

#[test]
fn future_minor_numbers_do_not_fail_supported_major_or_its_ceiling() -> Result<(), ReaderError> {
    let context = ProtocolVersion::parse("1.0")?;
    for input in [
        "1.0",
        "1.1",
        "1.2",
        "1.99999",
        "1.1844674407370955161600000000",
    ] {
        let version = ProtocolVersion::parse(input)?;
        version.ensure_supported_major()?;
        version.ensure_major_not_newer_than(context)?;
        assert_eq!(version.compare_major(context), Ordering::Equal);
    }
    Ok(())
}

#[test]
fn syntax_and_major_support_are_distinct_checks() -> Result<(), ReaderError> {
    for input in ["0.0", "2.0", "10.999", "18446744073709551616000.1"] {
        let value = ProtocolVersion::parse(input)?;
        assert_eq!(
            failure(value.ensure_supported_major()),
            Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor))
        );
        value.ensure_major_not_newer_than(value)?;
    }
    Ok(())
}

#[test]
fn major_order_is_numeric_for_wide_and_zero_padded_values() -> Result<(), ReaderError> {
    for (older, newer) in [
        ("0.999", "1.0"),
        ("9.999", "10.0"),
        ("099.0", "100.0"),
        ("18446744073709551615.0", "18446744073709551616.0"),
        (
            "9999999999999999999999999999999.0",
            "10000000000000000000000000000000.0",
        ),
    ] {
        let older = ProtocolVersion::parse(older)?;
        let newer = ProtocolVersion::parse(newer)?;
        assert_eq!(older.compare_major(newer), Ordering::Less);
        assert_eq!(newer.compare_major(older), Ordering::Greater);
        older.ensure_major_not_newer_than(newer)?;
        assert_eq!(
            failure(newer.ensure_major_not_newer_than(older)),
            Some(ErrorReason::Version(
                VersionErrorReason::MajorExceedsContext
            ))
        );
    }
    Ok(())
}

#[test]
fn version_errors_have_fixed_stack_values_and_no_input_context() {
    assert_eq!(
        core::mem::size_of::<ReaderError>(),
        core::mem::size_of::<ErrorReason>()
    );
    for (reason, message) in [
        (
            VersionErrorReason::TextTooLong,
            "reader version exceeds its byte limit",
        ),
        (
            VersionErrorReason::InvalidSyntax,
            "invalid reader version syntax",
        ),
        (
            VersionErrorReason::UnsupportedMajor,
            "unsupported reader major version",
        ),
        (
            VersionErrorReason::MajorExceedsContext,
            "reader major version exceeds its context",
        ),
    ] {
        let error = ReaderError::from(reason);
        assert_eq!(error.reason(), ErrorReason::Version(reason));
        assert_eq!(
            error.to_string(),
            format!("reader version failed: {message}")
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn comparison_agrees_with_independent_native_integer_order(
        a in any::<u64>(), b in any::<u64>(), minor_a in any::<u64>(), minor_b in any::<u64>(),
    ) {
        let left = format!("{a}.{minor_a}");
        let right = format!("{b}.{minor_b}");
        let parsed = ProtocolVersion::parse(&left).and_then(|a| {
            ProtocolVersion::parse(&right).map(|b| (a.compare_major(b), failure(a.ensure_major_not_newer_than(b))))
        });
        let expected_failure = if a > b { Some(ErrorReason::Version(VersionErrorReason::MajorExceedsContext)) } else { None };
        prop_assert_eq!(parsed.ok(), Some((a.cmp(&b), expected_failure)));
    }

    #[test]
    fn zero_padding_changes_no_numeric_result(a in any::<u64>(), b in any::<u64>()) {
        let plain = format!("{a}.{b}");
        let padded = format!("000{a}.000{b}");
        let checked = ProtocolVersion::parse(&plain).and_then(|plain| {
            ProtocolVersion::parse(&padded).map(|padded| (
                plain.compare_major(padded), plain.major_digits() == padded.major_digits(),
                plain.minor_digits() == padded.minor_digits(),
            ))
        });
        prop_assert_eq!(checked.ok(), Some((Ordering::Equal, true, true)));
    }
}
