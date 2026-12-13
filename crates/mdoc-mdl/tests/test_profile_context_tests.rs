// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed synthetic mDL profile acceptance and rejection regressions.
#[path = "support/create_profile.rs"]
mod fixture;
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_mdl::{AgeConclusion, ProfileErrorReason};
use mdoc_mdl::{
    MdlDocument, NoDrivingConstraintRules, ProfileKind, ProfilePurpose, UtcMdlPolicyClock,
    verify_mdl_profile,
};
use mdoc_verifier::prepare_ssi_issuer_input;
const LONG: &str = "2023-11-15T00:13:20Z";
#[test]
fn admin_dates_and_disclosed_subject_must_match_authenticated_context()
-> Result<(), support::TestError> {
    let policy = fixture::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
    let expiry = ValueRef::Text("2030-01-01");
    let wrongcountry = ValueRef::Text("CA");
    let wrongjurisdiction = ValueRef::Text("US-NY");
    let late = ValueRef::Text("2023-11-15");
    let old = ValueRef::Text("2023-11-13");
    for (name, value, expected) in [
        (
            "issuing_country",
            wrongcountry,
            ProfileErrorReason::IssuerCountryMismatch,
        ),
        (
            "issuing_jurisdiction",
            wrongjurisdiction,
            ProfileErrorReason::IssuerJurisdictionMismatch,
        ),
        (
            "issue_date",
            ValueRef::Tag(1004, &late),
            ProfileErrorReason::IssueDateInvalid,
        ),
    ] {
        let bytes = fixture::signed_response(
            &[
                (
                    mdoc_mdl::ISO_MDL_NAMESPACE,
                    "expiry_date",
                    ValueRef::Tag(1004, &expiry),
                ),
                (mdoc_mdl::ISO_MDL_NAMESPACE, name, value),
            ],
            LONG,
            false,
        )?;
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &fixture::Trust::default(),
                &fixture::Status::Good,
                &NoDrivingConstraintRules
            )),
            Some(expected)
        );
    }
    let expired = fixture::signed_response(
        &[(
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "expiry_date",
            ValueRef::Tag(1004, &old),
        )],
        LONG,
        false,
    )?;
    assert_eq!(
        fixture::reason(fixture::assess(
            expired.as_bytes(),
            &policy,
            &fixture::Trust::default(),
            &fixture::Status::Good,
            &NoDrivingConstraintRules
        )),
        Some(ProfileErrorReason::AdministrativelyExpired)
    );
    let today = ValueRef::Text("2023-11-14");
    let valid = fixture::signed_response(
        &[(
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "expiry_date",
            ValueRef::Tag(1004, &today),
        )],
        LONG,
        false,
    )?;
    fixture::assess(
        valid.as_bytes(),
        &policy,
        &fixture::Trust::default(),
        &fixture::Status::Good,
        &NoDrivingConstraintRules,
    )?;
    Ok(())
}
#[test]
fn age_positive_inference_and_tampering_never_become_caller_flags() -> Result<(), support::TestError>
{
    let expiry = ValueRef::Text("2030-01-01");
    let fields = [
        (
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "age_over_21",
            ValueRef::Bool(true),
        ),
        (
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "expiry_date",
            ValueRef::Tag(1004, &expiry),
        ),
    ];
    let policy = fixture::policy(
        ProfileKind::Iso2021,
        ProfilePurpose::AgeAtLeast { threshold: 18 },
    );
    let bytes = fixture::signed_response(&fields, LONG, false)?;
    assert_eq!(
        fixture::assess(
            bytes.as_bytes(),
            &policy,
            &fixture::Trust::default(),
            &fixture::Status::Good,
            &NoDrivingConstraintRules
        )?
        .1,
        Some(AgeConclusion::AtLeastRequested)
    );
    let older = fixture::policy(
        ProfileKind::Iso2021,
        ProfilePurpose::AgeAtLeast { threshold: 22 },
    );
    assert_eq!(
        fixture::reason(fixture::assess(
            bytes.as_bytes(),
            &older,
            &fixture::Trust::default(),
            &fixture::Status::Good,
            &NoDrivingConstraintRules
        )),
        Some(ProfileErrorReason::AgeNotEstablished)
    );
    let tampered = fixture::signed_response(&fields, LONG, true)?;
    assert_eq!(
        fixture::reason(fixture::assess(
            tampered.as_bytes(),
            &policy,
            &fixture::Trust::default(),
            &fixture::Status::Good,
            &NoDrivingConstraintRules
        )),
        Some(ProfileErrorReason::Authentication(
            mdoc_verifier::VerificationErrorReason::IssuerAuthenticationFailed.into()
        ))
    );
    Ok(())
}
#[test]
fn distinct_document_objects_cannot_share_a_receipt_context() -> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let bytes = fixture::signed_response(
        &[(
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "expiry_date",
            ValueRef::Tag(1004, &expiry),
        )],
        LONG,
        false,
    )?;
    let root =
        UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(support::TestError::Missing)?;
    let other = root.document_at(0)?.ok_or(support::TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let input = prepare_ssi_issuer_input(&other)?;
    let policy = fixture::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
    assert_eq!(
        verify_mdl_profile(
            &mdl,
            &input,
            &policy,
            &[mdoc_crypto::Sign1Suite::Es256P256],
            &UtcMdlPolicyClock::new(fixture::NOW),
            &fixture::Trust::default(),
            &fixture::Status::Good,
            &NoDrivingConstraintRules
        )
        .err()
        .map(|error| error.reason()),
        Some(ProfileErrorReason::ContextMismatch)
    );
    Ok(())
}
#[test]
fn resolver_context_is_destroyed_on_signature_failure_and_retained_until_success_drop()
-> Result<(), support::TestError> {
    use core::sync::atomic::{AtomicUsize, Ordering};
    struct Context<'a>(&'a AtomicUsize);
    impl Drop for Context<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl zeroize::ZeroizeOnDrop for Context<'_> {}
    let expiry = ValueRef::Text("2030-01-01");
    let bytes = fixture::signed_response(
        &[(
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "expiry_date",
            ValueRef::Tag(1004, &expiry),
        )],
        LONG,
        false,
    )?;
    let root =
        UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(support::TestError::Missing)?;
    let input = prepare_ssi_issuer_input(&doc)?;
    for valid in [true, false] {
        let dropped = AtomicUsize::new(0);
        let result = mdoc_verifier::authenticate_ssi_issuer_input(
            &input,
            fixture::NOW,
            &[mdoc_crypto::Sign1Suite::Es256P256],
            |_, _| {
                Some((
                    ssi_mdoc::MdocCertificatePathValidation {
                        public_key: zeroize::Zeroizing::new(if valid {
                            fixture::PUBLIC.to_vec()
                        } else {
                            vec![0; 65]
                        }),
                        not_before_unix: 1_600_000_000,
                        not_after_unix: 1_900_000_000,
                        iaca_not_before_unix: 1_600_000_000,
                        iaca_not_after_unix: 1_900_000_000,
                    },
                    Context(&dropped),
                ))
            },
        );
        assert_eq!(result.is_ok(), valid);
        assert_eq!(dropped.load(Ordering::SeqCst), usize::from(!valid));
        drop(result);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }
    Ok(())
}
#[test]
fn contradictory_age_claims_reject_identification_even_without_an_age_purpose()
-> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let bytes = fixture::signed_response(
        &[
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            ),
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "age_over_21",
                ValueRef::Bool(true),
            ),
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "age_over_18",
                ValueRef::Bool(false),
            ),
        ],
        LONG,
        false,
    )?;
    let policy = fixture::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
    assert_eq!(
        fixture::reason(fixture::assess(
            bytes.as_bytes(),
            &policy,
            &fixture::Trust::default(),
            &fixture::Status::Good,
            &NoDrivingConstraintRules
        )),
        Some(ProfileErrorReason::Mdl(
            mdoc_mdl::MdlErrorReason::ContradictoryAge.into()
        ))
    );
    Ok(())
}
#[test]
fn trusted_scope_conflicts_reject_without_jurisdiction_disclosure_and_timestamp_expiry_is_exclusive()
-> Result<(), support::TestError> {
    let policy = fixture::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
    let expiry = ValueRef::Text("2030-01-01");
    let bytes = fixture::signed_response(
        &[(
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "expiry_date",
            ValueRef::Tag(1004, &expiry),
        )],
        LONG,
        false,
    )?;
    let trust = fixture::Trust {
        certificate_jurisdiction: Some("US-NY"),
        ..Default::default()
    };
    assert_eq!(
        fixture::reason(fixture::assess(
            bytes.as_bytes(),
            &policy,
            &trust,
            &fixture::Status::Good,
            &NoDrivingConstraintRules
        )),
        Some(ProfileErrorReason::IssuerJurisdictionMismatch)
    );
    for (expiry, expected) in [
        (
            "2023-11-14T22:13:20Z",
            Some(ProfileErrorReason::AdministrativelyExpired),
        ),
        (
            "2023-11-14T22:13:21Z",
            Some(ProfileErrorReason::AdministrativelyExpired),
        ),
        ("2023-11-14T22:13:22Z", None),
    ] {
        let text = ValueRef::Text(expiry);
        let bytes = fixture::signed_response(
            &[(
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(0, &text),
            )],
            LONG,
            false,
        )?;
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &fixture::Trust::default(),
                &fixture::Status::Good,
                &NoDrivingConstraintRules
            )),
            expected
        );
    }
    Ok(())
}
