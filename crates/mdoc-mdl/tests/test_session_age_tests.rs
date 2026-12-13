// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Real signed age witnesses under actual original request, profile and session proof.

#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "support/create_profile.rs"]
mod create_profile;
#[path = "support/create_session_age.rs"]
mod holder;
#[path = "support/mod.rs"]
mod support;

use codec_cbor::general::ValueRef;
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentType, ElementIdentifier,
    IsoEncodingProfile, Namespace, RequestPlanProfile, RequestedElement, RequestedNamespace,
    RetentionIntent, UnverifiedDeviceResponse, encode_device_request, match_document_disclosures,
};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_mdl::{
    AgeConclusion, ISO_MDL_NAMESPACE as NS, MDL_DOCUMENT_TYPE as DOC, MdlDocument,
    NoDrivingConstraintRules, ProfileErrorReason, ProfileKind, ProfilePurpose,
    SessionAuthenticatedMdlAgeBinding, UtcMdlPolicyClock, bind_mdl_profile_age,
    bind_session_mdl_age, match_mdl_age_disclosures, verify_mdl_profile,
};
use mdoc_verifier::{
    AuthenticatedCoverageErrorReason, RequestCoverageDisposition, RequestCoveragePolicy,
    ResponseReusePolicy, UnspecifiedMultiplicity, VerificationErrorReason,
    evaluate_opened_request_coverage, prepare_ssi_issuer_input,
    with_authenticated_request_coverage, with_authenticated_request_documents,
};
use std::cell::Cell;
use support::TestError;

const POLICY: RequestCoveragePolicy = RequestCoveragePolicy {
    unspecified_multiplicity: UnspecifiedMultiplicity::SingleDocument,
    response_reuse: ResponseReusePolicy::Forbid,
};

#[test]
fn age_witness_binds_original_request_profile_session_and_device() -> Result<(), TestError> {
    static_assertions::assert_impl_all!(SessionAuthenticatedMdlAgeBinding<'static>:zeroize::ZeroizeOnDrop);
    static_assertions::assert_not_impl_any!(SessionAuthenticatedMdlAgeBinding<'static>:Clone,Copy);
    for draft in [false, true] {
        holder::with_session(
            if draft {
                IsoEncodingProfile::Edition2Draft
            } else {
                IsoEncodingProfile::Iso2021
            },
            |session| {
                for answer in [false, true] {
                    let expiry = ValueRef::Text("2030-01-01");
                    let fields = [
                        (NS, "expiry_date", ValueRef::Tag(1004, &expiry)),
                        (NS, "age_over_21", ValueRef::Bool(answer)),
                    ];
                    let bytes = holder::signed_response(&fields, session, 1)?;
                    let response = UnverifiedDeviceResponse::parse::<{ holder::MAX }>(
                        bytes.as_bytes(),
                        session.context().engagement().encoding_profile(),
                    )?;
                    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
                    let mdl = MdlDocument::parse(&document)?;
                    let input = prepare_ssi_issuer_input(&document)?;
                    let profile_policy = create_profile::policy(
                        if draft {
                            ProfileKind::Edition2Draft
                        } else {
                            ProfileKind::Iso2021
                        },
                        ProfilePurpose::Identification,
                    );
                    let profile = verify_mdl_profile(
                        &mdl,
                        &input,
                        &profile_policy,
                        holder::SUITES,
                        &UtcMdlPolicyClock::new(certificate::NOW),
                        &holder::Issuers,
                        &create_profile::Status::Good,
                        &NoDrivingConstraintRules,
                    )?;
                    // Identification succeeds without turning a different original age
                    // question into the selected profile purpose.
                    assert_eq!(profile.age_conclusion(), None);
                    for query in [
                        "age_over_00",
                        "age_over_18",
                        "age_over_21",
                        "age_over_65",
                        "age_over_99",
                    ] {
                        let kind = DocumentType::new(DOC)?;
                        let ns = Namespace::new(NS)?;
                        let name = ElementIdentifier::new(query)?;
                        let elements = [RequestedElement::new(
                            &name,
                            RetentionIntent::TransactionOnly,
                        )];
                        let namespaces = [RequestedNamespace::new(&ns, &elements)?];
                        let documents = [DisclosureRequest::new(&kind, &namespaces)?];
                        let plan = DeviceRequestPlan::new(
                            if draft {
                                RequestPlanProfile::Edition2Draft
                            } else {
                                RequestPlanProfile::Iso2021
                            },
                            &documents,
                            None,
                        )?;
                        let request = encode_device_request::<4096>(&plan)?;
                        let matched = match_document_disclosures(
                            &request,
                            DocumentRequestId::new(0),
                            &document,
                        )?;
                        let equal_match = match_document_disclosures(
                            &request,
                            DocumentRequestId::new(0),
                            &document,
                        )?;
                        let ages = match_mdl_age_disclosures(&matched, &mdl)?;
                        let bound = ages.requested_age(0, 0)?;
                        let issuer_age = bind_mdl_profile_age(&bound, &profile)?;
                        let foreign_ages = match_mdl_age_disclosures(&equal_match, &mdl)?;
                        let foreign_bound = foreign_ages.requested_age(0, 0)?;
                        let foreign_age = bind_mdl_profile_age(&foreign_bound, &profile)?;
                        let associations = [&matched];
                        let coverage = evaluate_opened_request_coverage(
                            &request,
                            &response,
                            &[],
                            &associations,
                            &[],
                            POLICY,
                        )?;
                        let status = certificate::Status::new(None);
                        let expected = if answer
                            && matches!(query, "age_over_00" | "age_over_18" | "age_over_21")
                        {
                            AgeConclusion::AtLeastRequested
                        } else if !answer
                            && matches!(query, "age_over_21" | "age_over_65" | "age_over_99")
                        {
                            AgeConclusion::BelowRequested
                        } else {
                            AgeConclusion::Undetermined
                        };
                        with_authenticated_request_documents(
                            &coverage,
                            session,
                            &ReallyMeCrypto,
                            holder::authentication_policy(&status, certificate::NOW),
                            |proof| -> Result<(), TestError> {
                                let authenticated =
                                    proof.associations().next().ok_or(TestError::Missing)?;
                                let age = bind_session_mdl_age(&issuer_age, &authenticated)?;
                                assert_eq!(age.conclusion()?, expected);
                                assert_eq!(age.attested_at(), certificate::SIGNED);
                                assert_eq!(
                                    age.witness()?.is_some(),
                                    expected != AgeConclusion::Undetermined
                                );
                                assert!(core::ptr::eq(age.issuer_binding(), &issuer_age));
                                assert!(core::ptr::eq(
                                    age.document_authentication(),
                                    &authenticated
                                ));
                                assert!(core::ptr::eq(
                                    age.document_authentication().owner().transcript(),
                                    session
                                ));
                                assert_eq!(
                                    age.issuer_binding()
                                        .age_binding()
                                        .target_identifier()
                                        .as_str(),
                                    query
                                );
                                assert!(core::ptr::eq(
                                    age.issuer_binding().age_binding().source_selection(),
                                    &elements[0]
                                ));
                                assert_eq!(
                                    format!("{age:?}"),
                                    "SessionAuthenticatedMdlAgeBinding(REDACTED)"
                                );
                                if let Some(witness) = age.witness()? {
                                    assert_eq!(witness.identifier(), "age_over_21");
                                    assert_eq!(
                                        witness.value_cbor(),
                                        if answer { b"\xf5" } else { b"\xf4" }
                                    );
                                    assert_eq!(
                                        witness.value_cbor().as_ptr(),
                                        issuer_age
                                            .witness()?
                                            .ok_or(TestError::Missing)?
                                            .value_cbor()
                                            .as_ptr()
                                    );
                                }
                                assert_eq!(
                                    bind_session_mdl_age(&foreign_age, &authenticated)
                                        .err()
                                        .map(|e| e.reason()),
                                    Some(ProfileErrorReason::ContextMismatch)
                                );
                                Ok(())
                            },
                        )??;
                        let now = certificate::NOW.checked_add(1).ok_or(TestError::Missing)?;
                        with_authenticated_request_documents(
                            &coverage,
                            session,
                            &ReallyMeCrypto,
                            holder::authentication_policy(&status, now),
                            |proof| -> Result<(), TestError> {
                                let authenticated =
                                    proof.associations().next().ok_or(TestError::Missing)?;
                                assert_eq!(
                                    bind_session_mdl_age(&issuer_age, &authenticated)
                                        .err()
                                        .map(|e| e.reason()),
                                    Some(ProfileErrorReason::ContextMismatch)
                                );
                                Ok(())
                            },
                        )??;
                        let uncovered = usize::from(query != "age_over_21");
                        assert_eq!(matched.uncovered_element_count(), uncovered);
                        assert_eq!(
                            coverage.coverage().disposition(),
                            if uncovered == 0 {
                                RequestCoverageDisposition::Covered
                            } else {
                                RequestCoverageDisposition::Uncovered
                            }
                        );
                        let invoked = Cell::new(false);
                        let strict = with_authenticated_request_coverage(
                            &coverage,
                            session,
                            &ReallyMeCrypto,
                            holder::authentication_policy(&status, certificate::NOW),
                            |_| invoked.set(true),
                        );
                        if uncovered == 0 {
                            strict?;
                            assert!(invoked.get());
                        } else {
                            assert_eq!(
                                strict.err().map(|e| e.reason()),
                                Some(VerificationErrorReason::AuthenticatedCoverage(
                                    AuthenticatedCoverageErrorReason::CoverageIncomplete
                                ))
                            );
                            assert!(!invoked.get());
                        }
                    }
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}
