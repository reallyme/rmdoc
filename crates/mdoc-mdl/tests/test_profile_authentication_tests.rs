// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed synthetic mDL profile acceptance and rejection regressions.
#[path = "support/create_profile.rs"]
mod fixture;
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_mdl::{
    CredentialFreshnessPolicy, MdlDocument, MdlProfilePolicy, NoDrivingConstraintRules,
    ProfileKind, ProfilePurpose, UtcMdlPolicyClock, verify_mdl_profile,
};
use mdoc_verifier::prepare_ssi_issuer_input;
#[test]
fn real_signed_issuer_claims_reach_policy() -> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let bytes = fixture::signed_response(
        &[
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            ),
            (
                mdoc_mdl::AAMVA_NAMESPACE,
                "DHS_compliance",
                ValueRef::Text("F"),
            ),
        ],
        "2023-11-15T00:13:20Z",
        false,
    )?;
    let root =
        UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(support::TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let input = prepare_ssi_issuer_input(&doc)?;
    let policy = MdlProfilePolicy::new(
        ProfileKind::UsRealId,
        ProfilePurpose::Identification,
        60,
        CredentialFreshnessPolicy::RequireStatus {
            max_age_seconds: 60,
        },
    );
    let receipt = verify_mdl_profile(
        &mdl,
        &input,
        &policy,
        &[mdoc_crypto::Sign1Suite::Es256P256],
        &UtcMdlPolicyClock::new(fixture::NOW),
        &fixture::Trust::default(),
        &fixture::Status::Good,
        &NoDrivingConstraintRules,
    )?;
    assert!(core::ptr::eq(receipt.claims().mdl(), &mdl));
    assert!(core::ptr::eq(receipt.policy(), &policy));
    Ok(())
}
use mdoc_mdl::{
    EuropeanAcceptanceBasis, EuropeanAttestationKind, IssuerAuthorization, ProfileErrorReason,
    ProfileField, ProfileTrustErrorReason, StatusAssurance,
};
const LONG: &str = "2023-11-15T00:13:20Z";
#[test]
fn real_id_requires_authentic_f_and_scoped_current_authority() -> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let policy = fixture::policy(ProfileKind::UsRealId, ProfilePurpose::Identification);
    for (claim, expected) in [
        (Some("F"), None),
        (Some("N"), Some(ProfileErrorReason::RealIdNonCompliant)),
        (
            None,
            Some(ProfileErrorReason::MissingDisclosure(
                ProfileField::DhsCompliance,
            )),
        ),
    ] {
        let mut fields = vec![(
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "expiry_date",
            ValueRef::Tag(1004, &expiry),
        )];
        if let Some(claim) = claim {
            fields.push((
                mdoc_mdl::AAMVA_NAMESPACE,
                "DHS_compliance",
                ValueRef::Text(claim),
            ));
        }
        let bytes = fixture::signed_response(&fields, LONG, false)?;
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
    let bytes = fixture::signed_response(
        &[
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            ),
            (
                mdoc_mdl::AAMVA_NAMESPACE,
                "DHS_compliance",
                ValueRef::Text("F"),
            ),
        ],
        LONG,
        false,
    )?;
    let cases = [
        (
            fixture::Trust {
                authorization: IssuerAuthorization::IsoDocumentSigner,
                ..Default::default()
            },
            ProfileErrorReason::WrongAuthorization,
        ),
        (
            fixture::Trust {
                country: "CA",
                ..Default::default()
            },
            ProfileErrorReason::WrongCountry,
        ),
        (
            fixture::Trust {
                jurisdiction: None,
                ..Default::default()
            },
            ProfileErrorReason::WrongAuthorization,
        ),
        (
            fixture::Trust {
                jurisdiction: Some("US-ca"),
                ..Default::default()
            },
            ProfileErrorReason::WrongAuthorization,
        ),
        (
            fixture::Trust {
                observed: fixture::NOW - 61,
                ..Default::default()
            },
            ProfileErrorReason::StaleEvidence,
        ),
        (
            fixture::Trust {
                observed: fixture::NOW + 1,
                ..Default::default()
            },
            ProfileErrorReason::FutureEvidence,
        ),
        (
            fixture::Trust {
                not_before: fixture::NOW + 1,
                ..Default::default()
            },
            ProfileErrorReason::PolicyNotEffective,
        ),
        (
            fixture::Trust {
                until: fixture::NOW,
                ..Default::default()
            },
            ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract),
        ),
        (
            fixture::Trust {
                reject: true,
                ..Default::default()
            },
            ProfileErrorReason::Trust(ProfileTrustErrorReason::Untrusted),
        ),
        (
            fixture::Trust {
                wrong_key: true,
                ..Default::default()
            },
            ProfileErrorReason::Authentication(
                mdoc_verifier::VerificationErrorReason::IssuerAuthenticationFailed.into(),
            ),
        ),
    ];
    for (trust, expected) in cases {
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &trust,
                &fixture::Status::Good,
                &NoDrivingConstraintRules
            )),
            Some(expected)
        );
    }
    Ok(())
}
#[test]
fn european_both_qualified_routes_and_explicit_recognition_basis() -> Result<(), support::TestError>
{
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
    let policy = fixture::policy(ProfileKind::European2026, ProfilePurpose::Identification);
    for attestation in [
        EuropeanAttestationKind::Qualified,
        EuropeanAttestationKind::PublicSectorAuthenticSource,
    ] {
        for acceptance in [
            EuropeanAcceptanceBasis::NationalAcceptance,
            EuropeanAcceptanceBasis::ApplicableMutualRecognition,
        ] {
            let trust = fixture::Trust {
                country: "MT",
                jurisdiction: None,
                authorization: IssuerAuthorization::European {
                    attestation,
                    acceptance,
                },
                ..Default::default()
            };
            assert_eq!(
                fixture::assess(
                    bytes.as_bytes(),
                    &policy,
                    &trust,
                    &fixture::Status::Good,
                    &NoDrivingConstraintRules
                )?
                .0,
                StatusAssurance::FreshCredentialStatus
            );
        }
    }
    for (trust, expected) in [
        (
            fixture::Trust::default(),
            ProfileErrorReason::WrongAuthorization,
        ),
        (
            fixture::Trust {
                country: "GB",
                jurisdiction: None,
                authorization: IssuerAuthorization::European {
                    attestation: EuropeanAttestationKind::Qualified,
                    acceptance: EuropeanAcceptanceBasis::NationalAcceptance,
                },
                ..Default::default()
            },
            ProfileErrorReason::WrongCountry,
        ),
    ] {
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &policy,
                &trust,
                &fixture::Status::Good,
                &NoDrivingConstraintRules
            )),
            Some(expected)
        );
    }
    Ok(())
}
#[test]
fn status_unknown_revoked_stale_and_eu_one_hour_boundary() -> Result<(), support::TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let eu = fixture::Trust {
        country: "MT",
        jurisdiction: None,
        authorization: IssuerAuthorization::European {
            attestation: EuropeanAttestationKind::Qualified,
            acceptance: EuropeanAcceptanceBasis::NationalAcceptance,
        },
        ..Default::default()
    };
    let fields = [(
        mdoc_mdl::ISO_MDL_NAMESPACE,
        "expiry_date",
        ValueRef::Tag(1004, &expiry),
    )];
    let require = fixture::policy(ProfileKind::European2026, ProfilePurpose::Identification);
    let short = MdlProfilePolicy::new(
        ProfileKind::European2026,
        ProfilePurpose::Identification,
        60,
        CredentialFreshnessPolicy::ShortLivedMso {
            max_duration_seconds: 7200,
            max_status_age_seconds: 60,
        },
    );
    for (until, duration_allowed) in [
        ("2023-11-14T23:13:19Z", true),
        ("2023-11-14T23:13:20Z", true),
        ("2023-11-14T23:13:21Z", false),
    ] {
        let bytes = fixture::signed_response(&fields, until, false)?;
        for (status, expected) in [
            (
                fixture::Status::Revoked,
                ProfileErrorReason::CredentialRevoked,
            ),
            (fixture::Status::Stale, ProfileErrorReason::StaleEvidence),
            (fixture::Status::Future, ProfileErrorReason::FutureEvidence),
        ] {
            assert_eq!(
                fixture::reason(fixture::assess(
                    bytes.as_bytes(),
                    &short,
                    &eu,
                    &status,
                    &NoDrivingConstraintRules
                )),
                Some(expected)
            );
        }
        assert_eq!(
            fixture::reason(fixture::assess(
                bytes.as_bytes(),
                &require,
                &eu,
                &fixture::Status::Unknown,
                &NoDrivingConstraintRules
            )),
            Some(ProfileErrorReason::CredentialStatusRequired)
        );
        let result = fixture::assess(
            bytes.as_bytes(),
            &short,
            &eu,
            &fixture::Status::Unknown,
            &NoDrivingConstraintRules,
        );
        if duration_allowed {
            assert_eq!(result?.0, StatusAssurance::ShortLivedTechnicalWindow);
        } else {
            assert_eq!(
                fixture::reason(result),
                Some(ProfileErrorReason::CredentialStatusRequired)
            );
        }
    }
    Ok(())
}
