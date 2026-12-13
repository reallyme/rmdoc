// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected ownership, redaction and trusted temporal-boundary regressions.
use mdoc_mdl::{
    ApprovedMdlIssuer, AuthenticatedMdlClaims, CredentialStatusEvidence, EvidenceWindow,
    MdlCalendarDate, MdlIssuerProfile, MdlIssuerSubject, MdlPolicyClock, MdlProfileReceipt,
    ProfileErrorReason, UtcMdlPolicyClock,
};
use zeroize::ZeroizeOnDrop;
static_assertions::assert_impl_all!(mdoc_mdl::DrivingEvaluationContext<'static>:ZeroizeOnDrop);
static_assertions::assert_not_impl_any!(mdoc_mdl::DrivingEvaluationContext<'static>:Clone,Copy);
static_assertions::assert_impl_all!(MdlIssuerSubject:ZeroizeOnDrop);
static_assertions::assert_impl_all!(MdlIssuerProfile:ZeroizeOnDrop);
static_assertions::assert_impl_all!(ApprovedMdlIssuer:ZeroizeOnDrop);
static_assertions::assert_impl_all!(EvidenceWindow:ZeroizeOnDrop);
static_assertions::assert_impl_all!(CredentialStatusEvidence:ZeroizeOnDrop);
static_assertions::assert_impl_all!(AuthenticatedMdlClaims<'static>:ZeroizeOnDrop);
static_assertions::assert_impl_all!(MdlProfileReceipt<'static>:ZeroizeOnDrop);
static_assertions::assert_not_impl_any!(MdlIssuerSubject:Clone,Copy);
static_assertions::assert_not_impl_any!(MdlProfileReceipt<'static>:Clone,Copy);
#[test]
fn trusted_subject_window_and_clock_reject_malformed_or_unrepresentable_data()
-> Result<(), mdoc_mdl::ProfileError> {
    for country in ["", "us", "USA", "U1", "é"] {
        assert_eq!(
            MdlIssuerSubject::new(country, None, None)
                .err()
                .map(|error| error.reason()),
            Some(ProfileErrorReason::InvalidIssuerSubject)
        );
    }
    for jurisdiction in ["", &"X".repeat(257)] {
        assert_eq!(
            MdlIssuerSubject::new("US", Some(jurisdiction), None)
                .err()
                .map(|error| error.reason()),
            Some(ProfileErrorReason::InvalidIssuerSubject)
        );
    }
    for (begin, observed, end) in [(2, 1, 2), (1, 2, 2), (3, 1, 2)] {
        assert_eq!(
            EvidenceWindow::new(begin, observed, end)
                .err()
                .map(|error| error.reason()),
            Some(ProfileErrorReason::ProviderContract)
        );
    }
    // An authenticated registry can publish a future effective policy in advance.
    EvidenceWindow::new(3, 1, 4)?;
    let subject = MdlIssuerSubject::new("US", Some("US-CA"), Some("US-CA"))?;
    let clock = UtcMdlPolicyClock::new(1_700_000_001);
    assert_eq!(
        clock
            .issuer_calendar_date(&subject, 1_700_000_001)?
            .as_str()?,
        "2023-11-14"
    );
    assert_eq!(
        clock
            .issuer_calendar_date(&subject, u64::MAX)
            .err()
            .map(|error| error.reason()),
        Some(ProfileErrorReason::ClockRange)
    );
    for date in ["1900-02-29", "2023-11-31", "2023-1-01", ""] {
        assert_eq!(
            MdlCalendarDate::new(date).err().map(|error| error.reason()),
            Some(ProfileErrorReason::ClockRange)
        );
    }
    assert_eq!(format!("{subject:?}"), "MdlIssuerSubject(REDACTED)");
    assert_eq!(
        format!("{:?}", MdlCalendarDate::new("2000-02-29")?),
        "MdlCalendarDate(REDACTED)"
    );
    Ok(())
}
