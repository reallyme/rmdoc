// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cmp::Ordering;

use mdoc_core::{
    ErrorReason, MAX_VERSION_TEXT_BYTES, ProtocolVersion, ReaderError, VersionErrorReason,
};

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

fn parse(input: &[u8]) -> Result<Option<ProtocolVersion<'_>>, InvariantError> {
    let Ok(text) = core::str::from_utf8(input) else {
        return Ok(None);
    };
    match ProtocolVersion::parse(text) {
        Ok(value) => {
            if input.len() > MAX_VERSION_TEXT_BYTES || value.as_str().as_bytes() != input {
                return Err(InvariantReason::BytePreservation.into());
            }
            let supported = value
                .ensure_supported_major()
                .err()
                .map(ReaderError::reason);
            let expected = if value.major_digits() == "1" {
                None
            } else {
                Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor))
            };
            if supported != expected || value.ensure_major_not_newer_than(value).is_err() {
                return Err(InvariantReason::VersionBoundary.into());
            }
            Ok(Some(value))
        }
        Err(error) => {
            let expected = if input.len() > MAX_VERSION_TEXT_BYTES {
                VersionErrorReason::TextTooLong
            } else {
                VersionErrorReason::InvalidSyntax
            };
            if error.reason() != ErrorReason::Version(expected) {
                return Err(InvariantReason::RejectionReason.into());
            }
            Ok(None)
        }
    }
}

/// Exercise borrowed versions and major bounds across two NUL-separated inputs.
///
/// Absent a separator, the context is `1.0`. Invalid UTF-8 cannot enter the
/// string API. Lexical failures and context failures remain different reasons.
///
/// # Errors
/// Returns fixed byte-preservation, rejection or major-comparison invariant failures.
pub fn exercise_version_text(data: &[u8]) -> Result<(), InvariantError> {
    if data.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let mut parts = data.splitn(2, |byte| *byte == 0);
    let input = parts.next().ok_or(InvariantReason::InvalidSchema)?;
    let context = match parts.next() {
        Some(context) => context,
        None => b"1.0",
    };
    if let (Some(left), Some(right)) = (parse(input)?, parse(context)?) {
        let order = left.compare_major(right);
        if order.reverse() != right.compare_major(left) {
            return Err(InvariantReason::VersionBoundary.into());
        }
        let expected = if order == Ordering::Greater {
            Some(ErrorReason::Version(
                VersionErrorReason::MajorExceedsContext,
            ))
        } else {
            None
        };
        if left
            .ensure_major_not_newer_than(right)
            .err()
            .map(ReaderError::reason)
            != expected
        {
            return Err(InvariantReason::VersionBoundary.into());
        }
    }
    Ok(())
}
