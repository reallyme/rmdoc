// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_mdl::{
    MdlCalendarDate, MdlIssuerSubject, MdlPolicyClock, ProfileError, UtcMdlPolicyClock,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Retain the verified exchange epoch while delegating only calendar conversion.
pub(crate) struct CapturedProfileClock<'a> {
    now: u64,
    calendar: Option<&'a dyn MdlPolicyClock>,
}
impl<'a> CapturedProfileClock<'a> {
    pub(crate) const fn new(now: u64, calendar: Option<&'a dyn MdlPolicyClock>) -> Self {
        Self { now, calendar }
    }
}
impl MdlPolicyClock for CapturedProfileClock<'_> {
    fn now_unix_seconds(&self) -> Result<u64, ProfileError> {
        Ok(self.now)
    }
    fn issuer_calendar_date(
        &self,
        issuer: &MdlIssuerSubject,
        unix: u64,
    ) -> Result<MdlCalendarDate, ProfileError> {
        match self.calendar {
            Some(calendar) => calendar.issuer_calendar_date(issuer, unix),
            None => UtcMdlPolicyClock::new(self.now).issuer_calendar_date(issuer, unix),
        }
    }
}
impl Drop for CapturedProfileClock<'_> {
    fn drop(&mut self) {
        self.now.zeroize();
    }
}
impl ZeroizeOnDrop for CapturedProfileClock<'_> {}
