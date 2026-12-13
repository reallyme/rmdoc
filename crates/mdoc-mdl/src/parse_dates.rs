// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_wire;
use crate::{MdlError, MdlErrorReason};
use codec_cbor::general::{Item, MajorType};
use time::{Date, OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

const FULL_DATE_TEXT_BYTES: usize = 10;
const UTC_TIMESTAMP_TEXT_BYTES: usize = 20;
const SECOND_COMPONENT: core::ops::Range<usize> = 17..19;
const FULL_DATE_TAG: u64 = 1004;
const TIMESTAMP_TAG: u64 = 0;
const FULL_DATE_FORMAT: &[time::format_description::BorrowedFormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day]");

/// Explicit ISO date carrier. A calendar date is not a timezone-free instant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MdlDateKind {
    /// RFC 8943 tag 1004 date-only text.
    FullDate,
    /// RFC 8949 tag 0 UTC date-time text with ISO restrictions.
    UtcTimestamp,
}
/// Borrowed calendar-validated date; retains exact tag/text bytes without normalization.
pub struct MdlDate<'a> {
    encoded: &'a [u8],
    text: &'a str,
    kind: MdlDateKind,
}
impl<'a> MdlDate<'a> {
    pub(crate) fn parse(item: &Item<'a>, allow_timestamp: bool) -> Result<Self, MdlError> {
        parse_wire::typed(item, MajorType::Tag)?;
        let header = item.frame().header();
        let mut children = item
            .children()
            .map_err(|_| MdlErrorReason::ProviderContract)?;
        let child = children
            .next()
            .ok_or(MdlErrorReason::ProviderContract)?
            .map_err(|_| MdlErrorReason::ProviderContract)?;
        let text = parse_wire::text(&child)?;
        let kind = match header.argument() {
            Some(FULL_DATE_TAG) => {
                if text.len() != FULL_DATE_TEXT_BYTES {
                    return Err(MdlErrorReason::InvalidDate.into());
                }
                Date::parse(text, FULL_DATE_FORMAT).map_err(|_| MdlErrorReason::InvalidDate)?;
                MdlDateKind::FullDate
            }
            Some(TIMESTAMP_TAG) if allow_timestamp => {
                // 2021 7.2.1 / DIS 13.4.2 prohibit fractions and local offsets.
                if text.len() != UTC_TIMESTAMP_TEXT_BYTES || !text.ends_with('Z') {
                    return Err(MdlErrorReason::InvalidDate.into());
                }
                OffsetDateTime::parse(text, &Rfc3339).map_err(|_| MdlErrorReason::InvalidDate)?;
                MdlDateKind::UtcTimestamp
            }
            _ => return Err(MdlErrorReason::InvalidDate.into()),
        };
        Ok(Self {
            encoded: item.frame().received_bytes(),
            text,
            kind,
        })
    }
    /// Borrow exact complete date encoding.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow original date text. Calendar validation does not prove authenticity.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.text
    }
    /// Return the explicitly validated date representation.
    #[must_use]
    pub const fn kind(&self) -> MdlDateKind {
        self.kind
    }
    /// Borrow the ISO calendar-day part without assigning a timezone to full-date.
    /// # Errors
    /// Returns a fixed contract reason for an inconsistent validated view.
    pub fn calendar_text(&self) -> Result<&'a str, MdlError> {
        self.text
            .get(..FULL_DATE_TEXT_BYTES)
            .ok_or(MdlErrorReason::ProviderContract.into())
    }
    /// Project a timestamp into protected epoch seconds. Date-only values require policy.
    /// # Errors
    /// Returns fixed date-only or calendar/provider reasons.
    pub fn unix_seconds(&self) -> Result<Zeroizing<i64>, MdlError> {
        if self.kind != MdlDateKind::UtcTimestamp {
            return Err(MdlErrorReason::DateIsNotInstant.into());
        }
        // Unix seconds cannot preserve a positive leap second. Keep valid source
        // text intact and require an explicit shared temporal policy for conversion.
        if self.text.get(SECOND_COMPONENT) == Some("60") {
            return Err(MdlErrorReason::LeapSecondPolicyRequired.into());
        }
        Ok(Zeroizing::new(
            OffsetDateTime::parse(self.text, &Rfc3339)
                .map_err(|_| MdlErrorReason::InvalidDate)?
                .unix_timestamp(),
        ))
    }
}
impl core::fmt::Debug for MdlDate<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlDate(REDACTED)")
    }
}
