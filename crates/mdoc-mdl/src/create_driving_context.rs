// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthenticatedMdlClaims, DrivingCriterion, MdlCalendarDate, MdlPolicyClock, ProfileError,
    ProfileKind,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Immutable driving-rule inputs created only after issuer/profile/status checks.
/// This retains the actual selected criterion and authenticated claims. The time
/// snapshot is the profile evaluation's snapshot; it is not a fresh provider clock.
/// Owned calendar/time data clears on drop and borrowed data retains its owners.
///
/// The calendar cannot escape its context:
/// ```compile_fail
/// use mdoc_mdl::{DrivingEvaluationContext, MdlCalendarDate};
/// fn invalid_calendar<'a>(context: DrivingEvaluationContext<'a>) -> &'a MdlCalendarDate {
///     context.issuer_calendar_day()
/// }
/// ```
pub struct DrivingEvaluationContext<'a> {
    claims: &'a AuthenticatedMdlClaims<'a>,
    criterion: &'a DrivingCriterion<'a>,
    profile: ProfileKind,
    now: u64,
    calendar: MdlCalendarDate,
}
impl Drop for DrivingEvaluationContext<'_> {
    fn drop(&mut self) {
        self.now.zeroize();
    }
}
impl ZeroizeOnDrop for DrivingEvaluationContext<'_> {}
impl<'a> DrivingEvaluationContext<'a> {
    pub(crate) fn new(
        claims: &'a AuthenticatedMdlClaims<'a>,
        profile: ProfileKind,
        criterion: &'a DrivingCriterion<'a>,
        clock: &impl MdlPolicyClock,
        now: u64,
    ) -> Result<Self, ProfileError> {
        let calendar = clock.issuer_calendar_date(claims.issuer_profile().subject(), now)?;
        Ok(Self {
            claims,
            criterion,
            profile,
            now,
            calendar,
        })
    }
    /// Borrow the exact issuer-authenticated document and trusted issuer metadata.
    #[must_use]
    pub const fn claims(&self) -> &'a AuthenticatedMdlClaims<'a> {
        self.claims
    }
    /// Borrow the actual requested category/class, without recreating its code.
    #[must_use]
    pub const fn criterion(&self) -> &'a DrivingCriterion<'a> {
        self.criterion
    }
    /// Return the explicitly selected profile, not an inference from country/code text.
    #[must_use]
    pub const fn profile(&self) -> ProfileKind {
        self.profile
    }
    /// Copy the same trusted epoch snapshot used for issuer/status/profile checks.
    #[must_use]
    pub const fn evaluated_at(&self) -> u64 {
        self.now
    }
    /// Borrow the one trusted issuer-calendar day used for category date checks.
    #[must_use]
    pub const fn issuer_calendar_day(&self) -> &MdlCalendarDate {
        &self.calendar
    }
}
impl core::fmt::Debug for DrivingEvaluationContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DrivingEvaluationContext(REDACTED)")
    }
}
