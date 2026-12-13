// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A maximal valid mapping cannot turn repeated semantic queries into unbounded work.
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
    DocumentRequestInfo, DocumentRequestOptions, DocumentType, ElementAlternativeRule,
    ElementAlternativeSet, ElementIdentifier, ElementReference, Namespace, RequestInformation,
    RequestPlanProfile, RequestedElement, RequestedNamespace, RetentionIntent,
    encode_device_request_with_info,
};
use mdoc_mdl::{
    BatchAcceptanceErrorReason, BatchAcceptancePolicy, BatchAgeRequirement, BatchSizePolicy,
    ProfileErrorReason, assess_mdl_batch,
};
use mdoc_verifier::{RequestCoveragePolicy, ResponseReusePolicy, UnspecifiedMultiplicity};
use support::TestError;
#[test]
fn bounded_semantic_work_rejects_a_large_signed_alias_graph() -> Result<(), TestError> {
    holder::with_session(mdoc_core::IsoEncodingProfile::Edition2Draft, |session| {
        let kind = DocumentType::new(mdoc_mdl::MDL_DOCUMENT_TYPE)?;
        let ns = Namespace::new(mdoc_mdl::ISO_MDL_NAMESPACE)?;
        let sources = (0..32)
            .map(|i| ElementIdentifier::new(&format!("custom_{i:02}")))
            .collect::<Result<Vec<_>, _>>()?;
        let fields = sources
            .iter()
            .map(|name| RequestedElement::new(name, RetentionIntent::TransactionOnly))
            .collect::<Vec<_>>();
        let namespaces = [RequestedNamespace::new(&ns, &fields)?];
        let documents = (0..16)
            .map(|_| DisclosureRequest::new(&kind, &namespaces))
            .collect::<Result<Vec<_>, _>>()?;
        let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
        let age = ElementIdentifier::new("age_over_65")?;
        let target = [ElementReference::new(&ns, &age)];
        let sets = (0..8)
            .map(|_| ElementAlternativeSet::new(&target))
            .collect::<Result<Vec<_>, _>>()?;
        let refs = sources
            .iter()
            .map(|name| ElementReference::new(&ns, name))
            .collect::<Vec<_>>();
        let rules = documents
            .iter()
            .map(|document| {
                refs.iter()
                    .map(|source| ElementAlternativeRule::new(document, source, &sets))
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let alternatives = rules
            .iter()
            .enumerate()
            .map(|(index, rules)| {
                DocumentElementAlternatives::new(
                    &plan,
                    Id::new(u64::try_from(index).map_err(|_| TestError::Missing)?),
                    rules,
                )
                .map_err(TestError::from)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let metadata = alternatives
            .iter()
            .map(|alternatives| {
                DocumentRequestInfo::new(
                    &plan,
                    alternatives.document_id(),
                    DocumentRequestOptions {
                        alternatives: Some(alternatives),
                        ..Default::default()
                    },
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let info = RequestInformation::new(&plan, &metadata, None)?;
        let request = encode_device_request_with_info::<1048576>(&info)?;
        let claims = [("age_over_21", ValueRef::Bool(true))];
        let returned = (0..32).map(|_| claims.as_slice()).collect::<Vec<_>>();
        let mapping = (0..16u64)
            .flat_map(|id| (0..32).map(move |position| (id, position)))
            .collect::<Vec<_>>();
        batch::with_batch(
            session,
            &request,
            &returned,
            &mapping,
            &[],
            RequestCoveragePolicy {
                unspecified_multiplicity: UnspecifiedMultiplicity::MultipleDocuments,
                response_reuse: ResponseReusePolicy::Allow,
            },
            certificate::NOW,
            |proof, profiles| {
                let policy = BatchAcceptancePolicy::default()
                    .with_age_requirement(BatchAgeRequirement::Positive)
                    .with_size_policy(BatchSizePolicy::ReportOnly);
                let result = assess_mdl_batch(proof, profiles, &policy);
                assert_eq!(
                    result.err().map(|error| error.reason()),
                    Some(ProfileErrorReason::BatchAcceptance(
                        BatchAcceptanceErrorReason::ResourceLimit
                    ))
                );
                Ok(())
            },
        )
    })
}
