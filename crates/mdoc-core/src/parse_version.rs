// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cmp::Ordering;

use crate::{ReaderError, VersionErrorReason};

/// Local byte/work cap for one borrowed protocol version, not an ISO size limit.
pub const MAX_VERSION_TEXT_BYTES: usize = 64;
const SUPPORTED_MAJOR_DIGITS: &str = "1";

/// Bounded public protocol metadata, preserving the exact borrowed wire text.
///
/// ISO/IEC 18013-5:2021 8.1 and the edition-2 DIS 8.3 distinguish major
/// compatibility from unknown minor versions. This view parses two nonempty
/// ASCII decimal components. Leading zeroes are accepted by local lexical policy
/// and ignored only during numeric comparison; original text is never rewritten.
/// No integer conversion limits the size of a minor number within the work cap.
///
/// Copying this view copies only immutable borrows of version metadata. It does
/// not own identity or cryptographic data. Diagnostics deliberately omit values.
///
/// A view cannot outlive its input owner:
/// ```compile_fail
/// use mdoc_core::{ProtocolVersion, ReaderError};
/// fn invalid_lifetime() -> Result<ProtocolVersion<'static>, ReaderError> {
///     let owned = String::from("1.0");
///     ProtocolVersion::parse(&owned)
/// }
/// ```
#[derive(Clone, Copy)]
pub struct ProtocolVersion<'a> {
    original: &'a str,
    major: &'a str,
    minor: &'a str,
}

impl<'a> ProtocolVersion<'a> {
    /// Parse a bounded version without allocating or establishing compatibility.
    ///
    /// # Errors
    /// Returns fixed `TextTooLong` or `InvalidSyntax` version reasons.
    pub fn parse(input: &'a str) -> Result<Self, ReaderError> {
        if input.len() > MAX_VERSION_TEXT_BYTES {
            return Err(VersionErrorReason::TextTooLong.into());
        }
        let (major, minor) = input
            .split_once('.')
            .ok_or(VersionErrorReason::InvalidSyntax)?;
        if !is_decimal(major) || !is_decimal(minor) {
            return Err(VersionErrorReason::InvalidSyntax.into());
        }
        Ok(Self {
            original: input,
            major: numeric_digits(major),
            minor: numeric_digits(minor),
        })
    }

    /// Borrow exact received text without reconstructing an authenticated envelope.
    #[must_use]
    pub const fn as_str(self) -> &'a str {
        self.original
    }

    /// Borrow significant major digits, or the static digit `0` for an all-zero part.
    #[must_use]
    pub const fn major_digits(self) -> &'a str {
        self.major
    }

    /// Borrow significant minor digits, independently of major compatibility.
    #[must_use]
    pub const fn minor_digits(self) -> &'a str {
        self.minor
    }

    /// Compare major numbers without parsing them into fixed-width integers.
    #[must_use]
    pub fn compare_major(self, other: Self) -> Ordering {
        self.major
            .len()
            .cmp(&other.major.len())
            .then_with(|| self.major.as_bytes().cmp(other.major.as_bytes()))
    }

    /// Check the major version implemented by both supported reader profiles.
    ///
    /// # Errors
    /// Returns `UnsupportedMajor` for every major number other than 1.
    pub fn ensure_supported_major(self) -> Result<(), ReaderError> {
        if self.major != SUPPORTED_MAJOR_DIGITS {
            return Err(VersionErrorReason::UnsupportedMajor.into());
        }
        Ok(())
    }

    /// Check a major-version ceiling supplied by the containing transaction.
    ///
    /// This is independent of major support and does not validate a message.
    /// Envelope code chooses the applicable engagement/request/response context;
    /// the primitive never compares minor numbers for this bound.
    ///
    /// # Errors
    /// Returns `MajorExceedsContext` if this major is newer than the context.
    pub fn ensure_major_not_newer_than(self, context: Self) -> Result<(), ReaderError> {
        if self.compare_major(context) == Ordering::Greater {
            return Err(VersionErrorReason::MajorExceedsContext.into());
        }
        Ok(())
    }
}

impl core::fmt::Debug for ProtocolVersion<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ProtocolVersion(REDACTED)")
    }
}

fn is_decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn numeric_digits(value: &str) -> &str {
    let significant = value.trim_start_matches('0');
    if significant.is_empty() {
        "0"
    } else {
        significant
    }
}
