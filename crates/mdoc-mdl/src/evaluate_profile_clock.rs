// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MdlIssuerSubject, ProfileError, ProfileErrorReason};
use std::io::Cursor;
use time::{Date, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
const CALENDAR_BYTES: usize = 10;
const CALENDAR_FORMAT: &[time::format_description::BorrowedFormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day]");

/// Owned calendar day supplied by an explicitly trusted clock/timezone adapter.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MdlCalendarDate {
    bytes: [u8; CALENDAR_BYTES],
}
impl MdlCalendarDate {
    /// Validate/copy an exact full-date day from a trusted calendar source.
    /// # Errors
    /// Returns fixed invalid-date, range or provider reasons without the date.
    pub fn new(text: &str) -> Result<Self, ProfileError> {
        if text.len() != CALENDAR_BYTES {
            return Err(ProfileErrorReason::ClockRange.into());
        }
        Date::parse(text, CALENDAR_FORMAT).map_err(|_| ProfileErrorReason::ClockRange)?;
        let bytes = <&[u8; CALENDAR_BYTES]>::try_from(text.as_bytes())
            .map_err(|_| ProfileErrorReason::ClockRange)?;
        Ok(Self { bytes: *bytes })
    }
    /// Borrow the checked calendar day; it is not a timezone-free instant.
    /// # Errors
    /// Returns a fixed provider-contract reason for corrupted internal text.
    pub fn as_str(&self) -> Result<&str, ProfileError> {
        core::str::from_utf8(&self.bytes).map_err(|_| ProfileErrorReason::ProviderContract.into())
    }
}
/// Trusted clock and issuer-jurisdiction calendar conversion boundary.
/// Native/SSI adapters own timezone databases and daylight-saving policy. Dates
/// for the current snapshot and MSO epochs must use the same declared policy.
pub trait MdlPolicyClock {
    /// Capture trusted current epoch seconds once for this evaluation.
    /// # Errors
    /// Returns fixed clock/provider reasons.
    fn now_unix_seconds(&self) -> Result<u64, ProfileError>;
    /// Project an epoch into the relevant issuer-jurisdiction calendar day.
    /// # Errors
    /// Returns fixed calendar/provider reasons without credential data.
    fn issuer_calendar_date(
        &self,
        issuer: &MdlIssuerSubject,
        unix: u64,
    ) -> Result<MdlCalendarDate, ProfileError>;
}
/// Explicit UTC calendar policy for applications that select UTC date evaluation.
/// This is not a substitute for a jurisdiction's required local-calendar adapter.
pub struct UtcMdlPolicyClock {
    now: u64,
}
impl UtcMdlPolicyClock {
    /// Select a trusted current epoch snapshot and UTC administrative-date policy.
    #[must_use]
    pub const fn new(now_unix: u64) -> Self {
        Self { now: now_unix }
    }
}
impl MdlPolicyClock for UtcMdlPolicyClock {
    fn now_unix_seconds(&self) -> Result<u64, ProfileError> {
        Ok(self.now)
    }
    fn issuer_calendar_date(
        &self,
        _issuer: &MdlIssuerSubject,
        unix: u64,
    ) -> Result<MdlCalendarDate, ProfileError> {
        let unix = i64::try_from(unix).map_err(|_| ProfileErrorReason::ClockRange)?;
        let instant = OffsetDateTime::from_unix_timestamp(unix)
            .map_err(|_| ProfileErrorReason::ClockRange)?;
        let mut output = Zeroizing::new([0u8; CALENDAR_BYTES]);
        let mut writer = Cursor::new(output.as_mut_slice());
        let written = instant
            .date()
            .format_into(&mut writer, CALENDAR_FORMAT)
            .map_err(|_| ProfileErrorReason::ClockRange)?;
        if written != CALENDAR_BYTES {
            return Err(ProfileErrorReason::ClockRange.into());
        }
        let text = core::str::from_utf8(output.as_slice())
            .map_err(|_| ProfileErrorReason::ProviderContract)?;
        MdlCalendarDate::new(text)
    }
}
impl core::fmt::Debug for MdlCalendarDate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlCalendarDate(REDACTED)")
    }
}
