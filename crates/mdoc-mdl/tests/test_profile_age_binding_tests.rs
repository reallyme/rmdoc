// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact original-request age inference under actual signed issuer profile evidence.

#[path = "support/create_profile.rs"]
mod fixture;
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{
    DeviceRequestPlan, DisclosureOrigin, DisclosureRequest, DocumentElementAlternatives,
    DocumentRequestId as Id, DocumentRequestInfo, DocumentRequestOptions, DocumentType,
    ElementAlternativeRule, ElementAlternativeSet, ElementIdentifier, ElementReference,
    IsoEncodingProfile, Namespace, RequestInformation, RequestPlanProfile, RequestedElement,
    RequestedNamespace, RetentionIntent, UnverifiedDeviceResponse, encode_device_request,
    encode_device_request_with_info, match_document_disclosures,
};
use mdoc_mdl::{
    AgeConclusion as Conclusion, ISO_MDL_NAMESPACE as NS, IssuerAuthenticatedMdlAgeBinding,
    MDL_DOCUMENT_TYPE as DOC, MdlAgeTargetRoute, MdlDocument, NoDrivingConstraintRules,
    ProfileErrorReason, ProfileKind, ProfilePurpose, StatusAssurance, UtcMdlPolicyClock,
    bind_mdl_profile_age, match_mdl_age_disclosures, verify_mdl_profile,
};
use support::TestError;

fn with_plan<T>(
    draft: bool,
    names: &[&str],
    test: impl FnOnce(&DeviceRequestPlan<'_>) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let kind = DocumentType::new(DOC)?;
    let ns = Namespace::new(NS)?;
    let identifiers = names
        .iter()
        .map(|name| ElementIdentifier::new(name))
        .collect::<Result<Vec<_>, _>>()?;
    let fields = identifiers
        .iter()
        .map(|name| RequestedElement::new(name, RetentionIntent::TransactionOnly))
        .collect::<Vec<_>>();
    let groups = [RequestedNamespace::new(&ns, &fields)?];
    let documents = [DisclosureRequest::new(&kind, &groups)?];
    test(&DeviceRequestPlan::new(
        if draft {
            RequestPlanProfile::Edition2Draft
        } else {
            RequestPlanProfile::Iso2021
        },
        &documents,
        None,
    )?)
}

#[test]
fn signed_claims_preserve_every_query_direction_and_exact_witness() -> Result<(), TestError> {
    static_assertions::assert_impl_all!(IssuerAuthenticatedMdlAgeBinding<'static>: zeroize::ZeroizeOnDrop);
    static_assertions::assert_not_impl_any!(IssuerAuthenticatedMdlAgeBinding<'static>: Clone, Copy);
    for draft in [false, true] {
        for claims in [
            vec![],
            vec![(0u8, true)],
            vec![(99, false)],
            vec![(16, true)],
            vec![(21, false)],
            vec![(30, true), (21, true)],
            vec![(12, false), (16, false)],
            vec![(16, true), (21, false)],
        ] {
            let names = claims
                .iter()
                .map(|(age, _)| format!("age_over_{age:02}"))
                .collect::<Vec<_>>();
            let expiry = ValueRef::Text("2030-01-01");
            let mut fields = vec![(NS, "expiry_date", ValueRef::Tag(1004, &expiry))];
            fields.extend(
                names
                    .iter()
                    .zip(&claims)
                    .map(|(name, (_, value))| (NS, name.as_str(), ValueRef::Bool(*value))),
            );
            let bytes = fixture::signed_response(&fields, "2023-11-15T00:13:20Z", false)?;
            let root = UnverifiedDeviceResponse::parse::<65536>(
                bytes.as_bytes(),
                if draft {
                    IsoEncodingProfile::Edition2Draft
                } else {
                    IsoEncodingProfile::Iso2021
                },
            )?;
            let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&doc)?;
            let input = mdoc_verifier::prepare_ssi_issuer_input(&doc)?;
            let policy = fixture::policy(
                if draft {
                    ProfileKind::Edition2Draft
                } else {
                    ProfileKind::Iso2021
                },
                ProfilePurpose::Identification,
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
            assert_eq!(receipt.age_conclusion(), None);
            for query in 0..100u8 {
                let requested = format!("age_over_{query:02}");
                with_plan(draft, &[&requested], |plan| {
                    let request = encode_device_request::<4096>(plan)?;
                    let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
                    let ages = match_mdl_age_disclosures(&generic, &mdl)?;
                    let binding = ages.requested_age(0, 0)?;
                    let authenticated = bind_mdl_profile_age(&binding, &receipt)?;
                    let best = claims
                        .iter()
                        .enumerate()
                        .filter(|(_, v)| v.1 && v.0 >= query)
                        .min_by_key(|(_, v)| v.0)
                        .or_else(|| {
                            claims
                                .iter()
                                .enumerate()
                                .filter(|(_, v)| !v.1 && v.0 <= query)
                                .max_by_key(|(_, v)| v.0)
                        });
                    let expected = best.map_or(Conclusion::Undetermined, |(_, v)| {
                        if v.1 {
                            Conclusion::AtLeastRequested
                        } else {
                            Conclusion::BelowRequested
                        }
                    });
                    assert_eq!(authenticated.conclusion()?, expected);
                    assert_eq!(authenticated.attested_at(), 1_700_000_000);
                    assert_eq!(authenticated.profile_receipt().evaluated_at(), fixture::NOW);
                    assert_eq!(
                        authenticated.profile_receipt().status_assurance(),
                        StatusAssurance::FreshCredentialStatus
                    );
                    assert!(core::ptr::eq(authenticated.age_binding(), &binding));
                    assert!(core::ptr::eq(authenticated.profile_receipt(), &receipt));
                    assert!(core::ptr::eq(
                        authenticated.profile_receipt().policy(),
                        &policy
                    ));
                    assert!(core::ptr::eq(
                        authenticated.age_binding().source_selection(),
                        &plan.documents()[0].namespaces()[0].elements()[0]
                    ));
                    assert_eq!(
                        format!("{authenticated:?}"),
                        "IssuerAuthenticatedMdlAgeBinding(REDACTED)"
                    );
                    match (best, authenticated.witness()?) {
                        (None, None) => {}
                        (Some((index, (_, value))), Some(witness)) => {
                            assert_eq!(witness.identifier(), names[index]);
                            assert_eq!(witness.origin(), DisclosureOrigin::Issuer);
                            assert_eq!(
                                witness.value_cbor(),
                                if *value { b"\xf5" } else { b"\xf4" }
                            );
                            let original = binding.witness()?.ok_or(TestError::Missing)?;
                            assert_eq!(
                                witness.value_cbor().as_ptr(),
                                original.value_cbor().as_ptr()
                            );
                        }
                        _ => return Err(TestError::Missing),
                    }
                    // This receipt does not override generic request coverage.
                    assert_eq!(
                        generic.uncovered_element_count(),
                        usize::from(!claims.iter().any(|v| v.0 == query))
                    );
                    Ok(())
                })?;
            }
        }
    }
    Ok(())
}

#[test]
fn successful_profile_purpose_cannot_replace_original_question() -> Result<(), TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let bytes = fixture::signed_response(
        &[
            (NS, "expiry_date", ValueRef::Tag(1004, &expiry)),
            (NS, "age_over_18", ValueRef::Bool(true)),
        ],
        "2023-11-15T00:13:20Z",
        false,
    )?;
    let root =
        UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let input = mdoc_verifier::prepare_ssi_issuer_input(&doc)?;
    let policy = fixture::policy(
        ProfileKind::Iso2021,
        ProfilePurpose::AgeAtLeast { threshold: 18 },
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
    assert_eq!(receipt.age_conclusion(), Some(Conclusion::AtLeastRequested));
    with_plan(false, &["age_over_16", "age_over_65"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
        let ages = match_mdl_age_disclosures(&generic, &mdl)?;
        for (index, expected) in [
            (0, Conclusion::AtLeastRequested),
            (1, Conclusion::Undetermined),
        ] {
            let age = ages.requested_age(0, index)?;
            let bound = bind_mdl_profile_age(&age, &receipt)?;
            assert_eq!(bound.conclusion()?, expected);
            assert_eq!(bound.witness()?.is_some(), index == 0);
        }
        Ok(())
    })
}

#[test]
fn byte_equal_documents_and_equal_views_cannot_replace_actual_owner() -> Result<(), TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let bytes = fixture::signed_response(
        &[
            (NS, "expiry_date", ValueRef::Tag(1004, &expiry)),
            (NS, "age_over_21", ValueRef::Bool(true)),
        ],
        "2023-11-15T00:13:20Z",
        false,
    )?;
    let root =
        UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let second_root =
        UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let other_view = root.document_at(0)?.ok_or(TestError::Missing)?;
    let other_root_doc = second_root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let same_document_mdl = MdlDocument::parse(&doc)?;
    let other_mdl = MdlDocument::parse(&other_view)?;
    let other_root_mdl = MdlDocument::parse(&other_root_doc)?;
    let input = mdoc_verifier::prepare_ssi_issuer_input(&doc)?;
    let policy = fixture::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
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
    with_plan(false, &["age_over_18"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        for (candidate_doc, candidate_mdl) in [
            (&doc, &same_document_mdl),
            (&other_view, &other_mdl),
            (&other_root_doc, &other_root_mdl),
        ] {
            let generic = match_document_disclosures(&request, Id::new(0), candidate_doc)?;
            let ages = match_mdl_age_disclosures(&generic, candidate_mdl)?;
            let binding = ages.requested_age(0, 0)?;
            assert_eq!(
                bind_mdl_profile_age(&binding, &receipt)
                    .err()
                    .map(|e| e.reason()),
                Some(ProfileErrorReason::ContextMismatch)
            );
        }
        Ok(())
    })
}

#[test]
fn alternative_keeps_source_retention_and_all_member_obligations() -> Result<(), TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let bytes = fixture::signed_response(
        &[
            (NS, "expiry_date", ValueRef::Tag(1004, &expiry)),
            (NS, "age_over_21", ValueRef::Bool(true)),
        ],
        "2023-11-15T00:13:20Z",
        false,
    )?;
    let root = UnverifiedDeviceResponse::parse::<65536>(
        bytes.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let input = mdoc_verifier::prepare_ssi_issuer_input(&doc)?;
    let policy = fixture::policy(ProfileKind::Edition2Draft, ProfilePurpose::Identification);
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
    let kind = DocumentType::new(DOC)?;
    let ns = Namespace::new(NS)?;
    let height = ElementIdentifier::new("height")?;
    let target = ElementIdentifier::new("age_over_18")?;
    let missing = ElementIdentifier::new("given_name")?;
    let selected = [RequestedElement::new(
        &height,
        RetentionIntent::IntendToRetain,
    )];
    let namespaces = [RequestedNamespace::new(&ns, &selected)?];
    let docs = [DisclosureRequest::new(&kind, &namespaces)?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &docs, None)?;
    let targets = [
        ElementReference::new(&ns, &target),
        ElementReference::new(&ns, &missing),
    ];
    let sets = [ElementAlternativeSet::new(&targets)?];
    let source = ElementReference::new(&ns, &height);
    let rules = [ElementAlternativeRule::new(&docs[0], &source, &sets)?];
    let alternatives = DocumentElementAlternatives::new(&plan, Id::new(0), &rules)?;
    let metadata = [DocumentRequestInfo::new(
        &plan,
        Id::new(0),
        DocumentRequestOptions {
            alternatives: Some(&alternatives),
            ..DocumentRequestOptions::default()
        },
    )?];
    let information = RequestInformation::new(&plan, &metadata, None)?;
    let request = encode_device_request_with_info::<4096>(&information)?;
    let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
    let ages = match_mdl_age_disclosures(&generic, &mdl)?;
    let binding = ages.alternative_age(0, 0, 0)?;
    let bound = bind_mdl_profile_age(&binding, &receipt)?;
    assert_eq!(bound.conclusion()?, Conclusion::AtLeastRequested);
    assert_eq!(
        bound.age_binding().route(),
        MdlAgeTargetRoute::Alternative {
            rule_index: 0,
            set_index: 0,
            member_index: 0
        }
    );
    assert!(core::ptr::eq(
        bound.age_binding().source_selection(),
        &selected[0]
    ));
    assert!(
        bound
            .age_binding()
            .source_selection()
            .retention()
            .intends_to_retain()
    );
    assert_eq!(
        bound.age_binding().target_identifier().as_str(),
        "age_over_18"
    );
    assert_eq!(generic.uncovered_element_count(), 1);
    assert!(matches!(
        ages.alternative_age(0, 0, 1).err().map(|e| e.reason()),
        Some(mdoc_mdl::MdlErrorReason::AgeBinding(
            mdoc_mdl::AgeBindingErrorReason::NotAgeTarget
        ))
    ));
    Ok(())
}

#[test]
fn tampering_trust_status_and_expiry_cannot_mint_profile_age_evidence() -> Result<(), TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let old = ValueRef::Text("2023-11-13");
    let policy = fixture::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
    for (tamper, trust, status, expiry, expected) in [
        (
            true,
            fixture::Trust::default(),
            fixture::Status::Good,
            &expiry,
            ProfileErrorReason::Authentication(
                mdoc_verifier::VerificationErrorReason::IssuerAuthenticationFailed.into(),
            ),
        ),
        (
            false,
            fixture::Trust {
                reject: true,
                ..Default::default()
            },
            fixture::Status::Good,
            &expiry,
            ProfileErrorReason::Trust(mdoc_mdl::ProfileTrustErrorReason::Untrusted),
        ),
        (
            false,
            fixture::Trust {
                wrong_key: true,
                ..Default::default()
            },
            fixture::Status::Good,
            &expiry,
            ProfileErrorReason::Authentication(
                mdoc_verifier::VerificationErrorReason::IssuerAuthenticationFailed.into(),
            ),
        ),
        (
            false,
            fixture::Trust::default(),
            fixture::Status::Revoked,
            &expiry,
            ProfileErrorReason::CredentialRevoked,
        ),
        (
            false,
            fixture::Trust::default(),
            fixture::Status::Stale,
            &expiry,
            ProfileErrorReason::StaleEvidence,
        ),
        (
            false,
            fixture::Trust::default(),
            fixture::Status::Unknown,
            &expiry,
            ProfileErrorReason::CredentialStatusRequired,
        ),
        (
            false,
            fixture::Trust::default(),
            fixture::Status::Good,
            &old,
            ProfileErrorReason::AdministrativelyExpired,
        ),
    ] {
        let bytes = fixture::signed_response(
            &[
                (NS, "age_over_21", ValueRef::Bool(true)),
                (NS, "expiry_date", ValueRef::Tag(1004, expiry)),
            ],
            "2023-11-15T00:13:20Z",
            tamper,
        )?;
        // The unverified request witness can exist even when authentication fails.
        let root = UnverifiedDeviceResponse::parse::<65536>(
            bytes.as_bytes(),
            IsoEncodingProfile::Iso2021,
        )?;
        let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
        let mdl = MdlDocument::parse(&doc)?;
        let input = mdoc_verifier::prepare_ssi_issuer_input(&doc)?;
        with_plan(false, &["age_over_18"], |plan| {
            let request = encode_device_request::<4096>(plan)?;
            let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
            let ages = match_mdl_age_disclosures(&generic, &mdl)?;
            let binding = ages.requested_age(0, 0)?;
            assert_eq!(
                binding.conclusion()?,
                if tamper {
                    Conclusion::Undetermined
                } else {
                    Conclusion::AtLeastRequested
                }
            );
            let result = verify_mdl_profile(
                &mdl,
                &input,
                &policy,
                &[mdoc_crypto::Sign1Suite::Es256P256],
                &UtcMdlPolicyClock::new(fixture::NOW),
                &trust,
                &status,
                &NoDrivingConstraintRules,
            );
            assert_eq!(result.err().map(|e| e.reason()), Some(expected));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn contradictory_or_device_claims_cannot_enter_the_issuer_profile_lane() -> Result<(), TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let fields = [
        (NS, "expiry_date", ValueRef::Tag(1004, &expiry)),
        (NS, "age_over_21", ValueRef::Bool(true)),
        (NS, "age_over_18", ValueRef::Bool(false)),
    ];
    let bytes = fixture::signed_response(&fields, "2023-11-15T00:13:20Z", false)?;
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
    let draft = fixture::policy(ProfileKind::Edition2Draft, ProfilePurpose::Identification);
    let device = fixture::signed_response_with_certificate(
        &fields[..1],
        "2023-11-15T00:13:20Z",
        false,
        vec![fixture::LEAF.to_vec()],
        Some("US-CA"),
        fixture::SubjectDisclosure::All,
    )?;
    assert_eq!(
        fixture::reason(fixture::assess(
            device.as_bytes(),
            &draft,
            &fixture::Trust::default(),
            &fixture::Status::Good,
            &NoDrivingConstraintRules
        )),
        Some(ProfileErrorReason::DeviceAuthenticationRequired)
    );
    Ok(())
}
