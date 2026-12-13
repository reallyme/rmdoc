// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signed batch acceptance uses original profiles, age targets and generated policy/results.

#[path = "support/create_batch_acceptance.rs"]
mod batch;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "support/create_profile.rs"]
mod create_profile;
#[path = "support/create_session_age.rs"]
mod holder;
mod support;

use codec_cbor::general::ValueRef;
#[path = "support/create_batch_plan.rs"]
mod plan;
use plan::with_plan;

use mdoc_mdl::{
    AcceptedMdlBatch, BatchAcceptanceErrorReason as BatchError, MdlBatchAssessment,
    ProfileErrorReason, assess_mdl_batch,
};
use mdoc_verifier::{RequestCoveragePolicy, ResponseReusePolicy, UnspecifiedMultiplicity};
use rmdoc_proto::v1::{
    BatchAcceptanceDisposition as Disposition, BatchAcceptancePolicy, BatchAgeRequirement as Age,
    BatchSizePolicy as Size,
};
use support::TestError;

const COVERAGE: RequestCoveragePolicy = RequestCoveragePolicy {
    unspecified_multiplicity: UnspecifiedMultiplicity::MultipleDocuments,
    response_reuse: ResponseReusePolicy::Allow,
};
fn policy(age: Age) -> BatchAcceptancePolicy {
    BatchAcceptancePolicy::default()
        .with_age_requirement(age)
        .with_size_policy(Size::ReportOnly)
}

#[test]
fn generated_age_policy_distinguishes_positive_negative_and_unknown_batches()
-> Result<(), TestError> {
    static_assertions::assert_impl_all!(MdlBatchAssessment<'static>:zeroize::ZeroizeOnDrop);
    static_assertions::assert_impl_all!(AcceptedMdlBatch<'static>:zeroize::ZeroizeOnDrop);
    static_assertions::assert_not_impl_any!(AcceptedMdlBatch<'static>:Clone,Copy);
    for draft in [false, true] {
        holder::with_session(
            if draft {
                mdoc_core::IsoEncodingProfile::Edition2Draft
            } else {
                mdoc_core::IsoEncodingProfile::Iso2021
            },
            |session| {
                for answer in [false, true] {
                    let claims = [("age_over_21", ValueRef::Bool(answer))];
                    for query in [
                        "age_over_00",
                        "age_over_18",
                        "age_over_21",
                        "age_over_65",
                        "age_over_99",
                    ] {
                        with_plan(draft, &[&[query]], |request| {
                            batch::with_batch(
                                session,
                                request,
                                &[&claims],
                                &[(0, 0)],
                                &[],
                                COVERAGE,
                                certificate::NOW,
                                |authentication, profiles| {
                                    for age in [Age::Answered, Age::Positive] {
                                        let policy = policy(age);
                                        let assessment =
                                            assess_mdl_batch(authentication, profiles, &policy)?;
                                        let positive = answer
                                            && matches!(
                                                query,
                                                "age_over_00" | "age_over_18" | "age_over_21"
                                            );
                                        let negative = !answer
                                            && matches!(
                                                query,
                                                "age_over_21" | "age_over_65" | "age_over_99"
                                            );
                                        let expected = if !positive && !negative {
                                            Disposition::Uncovered
                                        } else if negative && age == Age::Positive {
                                            Disposition::AgeNotEstablished
                                        } else {
                                            Disposition::Accepted
                                        };
                                        assert_eq!(
                                            assessment.outcome().disposition.as_known(),
                                            Some(expected)
                                        );
                                        assert_eq!(
                                            assessment.accepted().is_some(),
                                            expected == Disposition::Accepted
                                        );
                                        assert_eq!(assessment.outcome().unique_document_count, 1);
                                        assert_eq!(
                                            assessment.outcome().associations[0]
                                                .positive_age_target_count,
                                            u32::from(positive)
                                        );
                                        assert_eq!(assessment.outcome().associations.len(), 1);
                                        assert_eq!(
                                            assessment.outcome().associations[0]
                                                .uncovered_element_count,
                                            u32::from(!positive && !negative)
                                        );
                                        assert_eq!(
                                            assessment.outcome().associations[0]
                                                .age_not_established_count,
                                            u32::from(negative)
                                        );
                                        assert!(core::ptr::eq(
                                            assessment.authentication(),
                                            authentication
                                        ));
                                        assert!(core::ptr::eq(assessment.policy(), &policy));
                                        assert!(core::ptr::eq(
                                            assessment.profiles()[0],
                                            profiles[0]
                                        ));
                                        if let Some(accepted) = assessment.accepted() {
                                            assert!(core::ptr::eq(
                                                accepted.assessment(),
                                                &assessment
                                            ));
                                            assert_eq!(
                                                format!("{accepted:?}"),
                                                "AcceptedMdlBatch(REDACTED)"
                                            );
                                        }
                                        assert_eq!(
                                            format!("{assessment:?}"),
                                            "MdlBatchAssessment(REDACTED)"
                                        );
                                        assert_eq!(
                                            authentication.structural().coverage().associations()
                                                [0]
                                            .uncovered_element_count(),
                                            usize::from(query != "age_over_21")
                                        );
                                    }
                                    let invalid = BatchAcceptancePolicy::default();
                                    assert_eq!(
                                        assess_mdl_batch(authentication, profiles, &invalid)
                                            .err()
                                            .map(|e| e.reason()),
                                        Some(ProfileErrorReason::BatchAcceptance(
                                            BatchError::InvalidPolicy
                                        ))
                                    );
                                    let invalid = policy(Age::Positive).with_age_requirement(9i32);
                                    assert_eq!(
                                        assess_mdl_batch(authentication, profiles, &invalid)
                                            .err()
                                            .map(|e| e.reason()),
                                        Some(ProfileErrorReason::BatchAcceptance(
                                            BatchError::InvalidPolicy
                                        ))
                                    );
                                    let invalid = policy(Age::Positive).with_size_policy(9i32);
                                    assert_eq!(
                                        assess_mdl_batch(authentication, profiles, &invalid)
                                            .err()
                                            .map(|e| e.reason()),
                                        Some(ProfileErrorReason::BatchAcceptance(
                                            BatchError::InvalidPolicy
                                        ))
                                    );
                                    let policy = policy(Age::Positive);
                                    assert_eq!(
                                        assess_mdl_batch(authentication, &[], &policy)
                                            .err()
                                            .map(|e| e.reason()),
                                        Some(ProfileErrorReason::BatchAcceptance(
                                            BatchError::ProfileSetMismatch
                                        ))
                                    );
                                    Ok(())
                                },
                            )
                        })?;
                    }
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn every_instance_must_cover_without_merging_and_reuse_keeps_one_credential()
-> Result<(), TestError> {
    holder::with_session(mdoc_core::IsoEncodingProfile::Edition2Draft, |session| {
        let first = [("age_over_21", ValueRef::Bool(true))];
        let second = [("height", ValueRef::Unsigned(180))];
        with_plan(true, &[&["age_over_18", "height"]], |request| {
            batch::with_batch(
                session,
                request,
                &[&first, &second],
                &[(0, 0), (0, 1)],
                &[],
                COVERAGE,
                certificate::NOW,
                |proof, profiles| {
                    let policy = policy(Age::Positive);
                    let assessment = assess_mdl_batch(proof, profiles, &policy)?;
                    assert_eq!(
                        assessment.outcome().disposition.as_known(),
                        Some(Disposition::Uncovered)
                    );
                    assert!(assessment.accepted().is_none());
                    assert_eq!(
                        assessment.outcome().documents[0].associated_document_count,
                        2
                    );
                    assert_eq!(assessment.outcome().documents[0].accepted_document_count, 0);
                    assert!(
                        assessment
                            .outcome()
                            .associations
                            .iter()
                            .all(|row| row.uncovered_element_count == 1)
                    );
                    let swapped = [profiles[1], profiles[0]];
                    assert_eq!(
                        assess_mdl_batch(proof, &swapped, &policy)
                            .err()
                            .map(|e| e.reason()),
                        Some(ProfileErrorReason::BatchAcceptance(
                            BatchError::ProfileSetMismatch
                        ))
                    );
                    Ok(())
                },
            )
        })?;
        for second_query in ["age_over_16", "age_over_65"] {
            with_plan(true, &[&["age_over_18"], &[second_query]], |request| {
                batch::with_batch(
                    session,
                    request,
                    &[&first],
                    &[(0, 0), (1, 0)],
                    &[],
                    COVERAGE,
                    certificate::NOW,
                    |proof, profiles| {
                        let policy = policy(Age::Positive);
                        let assessment = assess_mdl_batch(proof, profiles, &policy)?;
                        assert_eq!(assessment.outcome().unique_document_count, 1);
                        assert_eq!(assessment.outcome().documents.len(), 2);
                        assert_eq!(
                            assessment.outcome().disposition.as_known(),
                            Some(if second_query == "age_over_16" {
                                Disposition::Accepted
                            } else {
                                Disposition::Uncovered
                            })
                        );
                        Ok(())
                    },
                )
            })?;
        }
        with_plan(true, &[&["age_over_18"]], |request| {
            batch::with_batch(
                session,
                request,
                &[&first],
                &[(0, 0)],
                &[],
                COVERAGE,
                certificate::NOW + 1,
                |proof, profiles| {
                    let policy = policy(Age::Positive);
                    assert_eq!(
                        assess_mdl_batch(proof, profiles, &policy)
                            .err()
                            .map(|e| e.reason()),
                        Some(ProfileErrorReason::BatchAcceptance(
                            BatchError::ProfileSetMismatch
                        ))
                    );
                    Ok(())
                },
            )
        })
    })
}

struct WrongSubject {
    country: &'static str,
    jurisdiction: Option<&'static str>,
}
impl mdoc_mdl::MdlIssuerTrustProvider for WrongSubject {
    fn validate_issuer(
        &self,
        chain: &[Vec<u8>],
        signed: u64,
        now: u64,
        _: mdoc_mdl::ProfileKind,
    ) -> Result<mdoc_mdl::ApprovedMdlIssuer, mdoc_mdl::ProfileTrustErrorReason> {
        fn invalid<E>(_: E) -> mdoc_mdl::ProfileTrustErrorReason {
            mdoc_mdl::ProfileTrustErrorReason::Contract
        }
        let path = mdoc_trust::resolve_ssi_issuer_path(
            chain,
            certificate::profiled(signed).map_err(invalid)?,
            signed,
            now,
            mdoc_trust::IssuerCertificateScope::MobileDrivingLicence,
            &mdoc_trust::SsiCertificateSignatures,
            &certificate::Status::new(None),
        )
        .map_err(invalid)?;
        let (not_before_unix, not_after_unix) = path.signer_validity();
        let (iaca_not_before_unix, iaca_not_after_unix) = path.anchor_validity();
        let (public_key, _) = path.into_key_and_context().map_err(invalid)?;
        mdoc_mdl::ApprovedMdlIssuer::new(
            ssi_mdoc::MdocCertificatePathValidation {
                public_key,
                not_before_unix,
                not_after_unix,
                iaca_not_before_unix,
                iaca_not_after_unix,
            },
            mdoc_mdl::MdlIssuerSubject::new(self.country, self.jurisdiction, self.jurisdiction)
                .map_err(invalid)?,
            mdoc_mdl::IssuerAuthorization::IsoDocumentSigner,
            mdoc_mdl::EvidenceWindow::new(now - 1, now, now + 600).map_err(invalid)?,
        )
        .map_err(invalid)
    }
}
struct GenericScope;
impl mdoc_verifier::RequestIssuerPolicy for GenericScope {
    fn scope(
        &self,
        _: &mdoc_core::ResponseDocument<'_>,
    ) -> Result<mdoc_trust::IssuerCertificateScope, mdoc_trust::IssuerTrustError> {
        Ok(mdoc_trust::IssuerCertificateScope::GenericMdoc)
    }
    fn configuration(
        &self,
        _: &mdoc_core::ResponseDocument<'_>,
        signed: u64,
    ) -> Result<ssi_trust::TrustConfig, mdoc_trust::IssuerTrustError> {
        certificate::profiled(signed)
    }
}
#[test]
fn actual_certificate_scope_and_subject_bind_profile_acceptance() -> Result<(), TestError> {
    holder::with_session(mdoc_core::IsoEncodingProfile::Iso2021, |session| {
        with_plan(false, &[&["age_over_18"]], |request| {
            let claims = [("age_over_21", ValueRef::Bool(true))];
            batch::with_batch(
                session,
                request,
                &[&claims],
                &[(0, 0)],
                &[],
                COVERAGE,
                certificate::NOW,
                |proof, profiles| {
                    let policy = policy(Age::Positive);
                    let mdl = profiles[0].claims().mdl();
                    let input = mdoc_verifier::prepare_ssi_issuer_input(mdl.document())?;
                    for provider in [
                        WrongSubject {
                            country: "GB",
                            jurisdiction: None,
                        },
                        WrongSubject {
                            country: "US",
                            jurisdiction: Some("US-NY"),
                        },
                    ] {
                        let altered = mdoc_mdl::verify_mdl_profile(
                            mdl,
                            &input,
                            profiles[0].policy(),
                            holder::SUITES,
                            &mdoc_mdl::UtcMdlPolicyClock::new(certificate::NOW),
                            &provider,
                            &create_profile::Status::Good,
                            &mdoc_mdl::NoDrivingConstraintRules,
                        )?;
                        let altered_profiles = [&altered];
                        assert_eq!(
                            assess_mdl_batch(proof, &altered_profiles, &policy)
                                .err()
                                .map(|e| e.reason()),
                            Some(ProfileErrorReason::BatchAcceptance(
                                BatchError::ProfileSetMismatch
                            ))
                        );
                    }
                    let status = certificate::Status::new(None);
                    let mut authentication =
                        holder::authentication_policy(&status, certificate::NOW);
                    authentication.issuers = &GenericScope;
                    mdoc_verifier::with_authenticated_request_documents(
                        proof.structural(),
                        proof.transcript(),
                        &mdoc_crypto::ReallyMeCrypto,
                        authentication,
                        |generic| -> Result<(), TestError> {
                            let failure = assess_mdl_batch(&generic, profiles, &policy)
                                .err()
                                .ok_or(TestError::Missing)?;
                            assert!(
                                matches!(failure.reason(),ProfileErrorReason::CertificateFields(error) if error.reason()==mdoc_trust::DocumentSignerFieldsErrorReason::ScopeRejected)
                            );
                            Ok(())
                        },
                    )??;
                    Ok(())
                },
            )
        })
    })
}
