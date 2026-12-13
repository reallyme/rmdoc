// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Original declared routes, complete alternatives and explicit size policy gate acceptance.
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
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentElementAlternatives, DocumentRequestId as Id,
    DocumentRequestInfo, DocumentRequestOptions, DocumentSet, DocumentType, ElementAlternativeRule,
    ElementAlternativeSet, ElementIdentifier, ElementReference, Namespace, RequestInformation,
    RequestPlanProfile, RequestUseCase, RequestedElement, RequestedNamespace, RetentionIntent,
    UseCaseRequirement, encode_device_request, encode_device_request_with_info,
};
use mdoc_mdl::assess_mdl_batch;
use mdoc_verifier::{
    AuthenticatedCoverageErrorReason, RequestCoveragePolicy, ResponseReusePolicy,
    UnspecifiedMultiplicity, UseCaseSelection, VerificationErrorReason,
};
use rmdoc_proto::v1::{
    BatchAcceptanceDisposition as Disposition, BatchAcceptancePolicy, BatchAgeRequirement as Age,
    BatchDocumentDisposition, BatchResponseSize, BatchSizePolicy as Size,
};
use std::cell::Cell;
use support::TestError;
const COVERAGE: RequestCoveragePolicy = RequestCoveragePolicy {
    unspecified_multiplicity: UnspecifiedMultiplicity::MultipleDocuments,
    response_reuse: ResponseReusePolicy::Allow,
};
fn policy(age: Age, size: Size) -> BatchAcceptancePolicy {
    BatchAcceptancePolicy::default()
        .with_age_requirement(age)
        .with_size_policy(size)
}

#[test]
fn only_one_whole_preferred_set_contributes_age_answers() -> Result<(), TestError> {
    holder::with_session(mdoc_core::IsoEncodingProfile::Edition2Draft, |session| {
        let kind = DocumentType::new(mdoc_mdl::MDL_DOCUMENT_TYPE)?;
        let ns = Namespace::new(mdoc_mdl::ISO_MDL_NAMESPACE)?;
        let height = ElementIdentifier::new("height")?;
        let eighteen = ElementIdentifier::new("age_over_18")?;
        let sixty_five = ElementIdentifier::new("age_over_65")?;
        let family = ElementIdentifier::new("family_name")?;
        let fields = [RequestedElement::new(
            &height,
            RetentionIntent::IntendToRetain,
        )];
        let namespaces = [RequestedNamespace::new(&ns, &fields)?];
        let documents = [DisclosureRequest::new(&kind, &namespaces)?];
        let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
        let source = ElementReference::new(&ns, &height);
        let first = [
            ElementReference::new(&ns, &sixty_five),
            ElementReference::new(&ns, &family),
        ];
        let second = [ElementReference::new(&ns, &eighteen)];
        let sets = [
            ElementAlternativeSet::new(&first)?,
            ElementAlternativeSet::new(&second)?,
        ];
        let rules = [ElementAlternativeRule::new(&documents[0], &source, &sets)?];
        let alternatives = DocumentElementAlternatives::new(&plan, Id::new(0), &rules)?;
        let metadata = [DocumentRequestInfo::new(
            &plan,
            Id::new(0),
            DocumentRequestOptions {
                alternatives: Some(&alternatives),
                ..Default::default()
            },
        )?];
        let information = RequestInformation::new(&plan, &metadata, None)?;
        let request = encode_device_request_with_info::<65536>(&information)?;
        for include_family in [false, true] {
            for include_height in [false, true] {
                let mut claims = vec![
                    ("age_over_18", ValueRef::Bool(true)),
                    ("age_over_21", ValueRef::Bool(false)),
                ];
                if include_family {
                    claims.push(("family_name", ValueRef::Text("Synthetic")));
                }
                if include_height {
                    claims.push(("height", ValueRef::Unsigned(180)));
                }
                batch::with_batch(
                    session,
                    &request,
                    &[&claims],
                    &[(0, 0)],
                    &[],
                    COVERAGE,
                    certificate::NOW,
                    |proof, profiles| {
                        for age in [Age::Answered, Age::Positive] {
                            let policy = policy(age, Size::ReportOnly);
                            let result = assess_mdl_batch(proof, profiles, &policy)?;
                            let negative = include_family && !include_height;
                            assert_eq!(
                                result.outcome().disposition.as_known(),
                                Some(if negative && age == Age::Positive {
                                    Disposition::AgeNotEstablished
                                } else {
                                    Disposition::Accepted
                                })
                            );
                            assert_eq!(
                                result.outcome().associations[0].age_not_established_count,
                                u32::from(negative)
                            );
                            assert_eq!(
                                result.outcome().associations[0].positive_age_target_count,
                                u32::from(!include_family && !include_height)
                            );
                            assert_eq!(result.outcome().associations[0].uncovered_element_count, 0);
                            let selected = result
                                .disclosures(0)?
                                .map(|field| field.identifier().to_owned())
                                .collect::<Vec<_>>();
                            assert_eq!(
                                selected,
                                if include_height {
                                    vec!["height"]
                                } else if include_family {
                                    vec!["age_over_21", "family_name"]
                                } else {
                                    vec!["age_over_18"]
                                }
                            );
                        }
                        assert!(fields[0].retention().intends_to_retain());
                        Ok(())
                    },
                )?;
            }
        }
        Ok(())
    })
}

#[test]
fn use_case_union_preserves_optional_requests_and_requires_explicit_mandatory_routes()
-> Result<(), TestError> {
    holder::with_session(mdoc_core::IsoEncodingProfile::Edition2Draft, |session| {
        let kind = DocumentType::new(mdoc_mdl::MDL_DOCUMENT_TYPE)?;
        let ns = Namespace::new(mdoc_mdl::ISO_MDL_NAMESPACE)?;
        let eighteen = ElementIdentifier::new("age_over_18")?;
        let sixty_five = ElementIdentifier::new("age_over_65")?;
        let expiry = ElementIdentifier::new("expiry_date")?;
        let first = [RequestedElement::new(
            &eighteen,
            RetentionIntent::TransactionOnly,
        )];
        let second = [RequestedElement::new(
            &sixty_five,
            RetentionIntent::TransactionOnly,
        )];
        let third = [RequestedElement::new(
            &expiry,
            RetentionIntent::TransactionOnly,
        )];
        let namespaces = [
            [RequestedNamespace::new(&ns, &first)?],
            [RequestedNamespace::new(&ns, &second)?],
            [RequestedNamespace::new(&ns, &third)?],
        ];
        let documents = namespaces
            .iter()
            .map(|namespaces| DisclosureRequest::new(&kind, namespaces))
            .collect::<Result<Vec<_>, _>>()?;
        let one = [Id::new(0)];
        let two = [Id::new(1)];
        let three = [Id::new(2)];
        let sets = [DocumentSet::new(&one)?, DocumentSet::new(&two)?];
        let extra = [DocumentSet::new(&three)?];
        let cases = [
            RequestUseCase::new(UseCaseRequirement::Mandatory, &sets, None)?,
            RequestUseCase::new(UseCaseRequirement::Optional, &extra, None)?,
        ];
        let plan =
            DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, Some(&cases))?;
        let request = encode_device_request::<65536>(&plan)?;
        let claims = [("age_over_21", ValueRef::Bool(true))];
        for (first_route, include_optional) in [(0, false), (1, false), (0, true)] {
            let mut choices = vec![UseCaseSelection::new(&request, 0, first_route)?];
            let mut mapping = vec![(
                u64::try_from(first_route).map_err(|_| TestError::Missing)?,
                0,
            )];
            if include_optional {
                choices.push(UseCaseSelection::new(&request, 1, 0)?);
                mapping.push((2, 0));
            }
            batch::with_batch(
                session,
                &request,
                &[&claims],
                &mapping,
                &choices,
                COVERAGE,
                certificate::NOW,
                |proof, profiles| {
                    let policy = policy(Age::Positive, Size::ReportOnly);
                    let result = assess_mdl_batch(proof, profiles, &policy)?;
                    assert_eq!(
                        result.outcome().disposition.as_known(),
                        Some(if first_route == 0 {
                            Disposition::Accepted
                        } else {
                            Disposition::Uncovered
                        })
                    );
                    assert_eq!(result.outcome().unique_document_count, 1);
                    assert_eq!(
                        result.outcome().documents[2].disposition.as_known(),
                        Some(if include_optional {
                            BatchDocumentDisposition::Accepted
                        } else {
                            BatchDocumentDisposition::NotSelected
                        })
                    );
                    Ok(())
                },
            )?;
        }
        let invoked = Cell::new(false);
        let result = batch::with_batch(
            session,
            &request,
            &[&claims],
            &[(0, 0)],
            &[],
            COVERAGE,
            certificate::NOW,
            |_, _| {
                invoked.set(true);
                Ok(())
            },
        );
        assert!(
            matches!(result,Err(TestError::Verification(error)) if error.reason()==VerificationErrorReason::AuthenticatedCoverage(AuthenticatedCoverageErrorReason::MappingIncomplete))
        );
        assert!(!invoked.get());
        Ok(())
    })
}

#[test]
fn exceeded_response_hint_is_reported_or_rejected_only_by_explicit_policy() -> Result<(), TestError>
{
    holder::with_session(mdoc_core::IsoEncodingProfile::Edition2Draft, |session| {
        let kind = DocumentType::new(mdoc_mdl::MDL_DOCUMENT_TYPE)?;
        let ns = Namespace::new(mdoc_mdl::ISO_MDL_NAMESPACE)?;
        let age = ElementIdentifier::new("age_over_18")?;
        let fields = [RequestedElement::new(
            &age,
            RetentionIntent::TransactionOnly,
        )];
        let namespaces = [RequestedNamespace::new(&ns, &fields)?];
        let documents = [DisclosureRequest::new(&kind, &namespaces)?];
        let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
        let metadata = [DocumentRequestInfo::new(
            &plan,
            Id::new(0),
            DocumentRequestOptions {
                maximum_response_size: Some(0),
                ..Default::default()
            },
        )?];
        let information = RequestInformation::new(&plan, &metadata, None)?;
        let request = encode_device_request_with_info::<65536>(&information)?;
        let claims = [("age_over_21", ValueRef::Bool(true))];
        batch::with_batch(
            session,
            &request,
            &[&claims],
            &[(0, 0)],
            &[],
            COVERAGE,
            certificate::NOW,
            |proof, profiles| {
                for size in [Size::ReportOnly, Size::RejectExceededHint] {
                    let policy = policy(Age::Positive, size);
                    let result = assess_mdl_batch(proof, profiles, &policy)?;
                    assert_eq!(
                        result.outcome().disposition.as_known(),
                        Some(if size == Size::ReportOnly {
                            Disposition::Accepted
                        } else {
                            Disposition::ResponseSizeRejected
                        })
                    );
                    assert_eq!(
                        result.outcome().documents[0].response_size.as_known(),
                        Some(BatchResponseSize::ExceedsHint)
                    );
                    assert_eq!(
                        result.outcome().documents[0].accepted_document_count,
                        u32::from(size == Size::ReportOnly)
                    );
                }
                Ok(())
            },
        )
    })
}
