// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Retained owned carrier bytes verify an age-adjusted mixed batch through real reader owners.
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "support/create_profile.rs"]
mod create_profile;
#[allow(
    dead_code,
    reason = "retained carrier tests use session/trust helpers without regenerating holder signatures"
)]
#[path = "support/create_session_age.rs"]
mod holder;
mod support;
use mdoc_core::{
    BoundEncryptedDocuments, DeviceRequestPlan, DisclosureRequest, DocumentRequestId as Id,
    DocumentRequestInfo, DocumentRequestOptions, DocumentType, ElementIdentifier,
    EncryptionParametersBytes, Namespace, RequestInformation, RequestPlanProfile, RequestedElement,
    RequestedNamespace, RetentionIntent, UnverifiedDeviceResponse, encode_device_request_with_info,
    encode_encryption_parameters, match_document_disclosures,
};
use mdoc_crypto::{
    CryptoError, DocumentResponseKey, EntropySource, P256_SCALAR_BYTES, ReallyMeCrypto,
};
use mdoc_mdl::{
    BatchAcceptanceDisposition, BatchAcceptancePolicy, BatchAgeRequirement, BatchSizePolicy,
    MdlDocument, NoDrivingConstraintRules, ProfileKind, ProfilePurpose, UtcMdlPolicyClock,
    assess_mdl_batch, verify_mdl_profile,
};
use mdoc_verifier::{
    RequestCoverageDisposition, RequestCoveragePolicy, ResponseReusePolicy,
    UnspecifiedMultiplicity, evaluate_opened_request_coverage, prepare_ssi_issuer_input,
    with_authenticated_request_documents,
};
use support::TestError;
const WIRE: &[u8] = include_bytes!("../../../vectors/batch/mixed-age-response.cbor");
struct Fixed;
impl EntropySource for Fixed {
    fn fill_candidate(&mut self, target: &mut [u8; P256_SCALAR_BYTES]) -> Result<(), CryptoError> {
        target.fill(5);
        Ok(())
    }
}
#[test]
fn plain_and_hpke_opened_instances_cover_original_age_queries() -> Result<(), TestError> {
    holder::with_session(mdoc_core::IsoEncodingProfile::Edition2Draft, |session| {
        let recipient =
            DocumentResponseKey::generate(&mut Fixed).map_err(|_| TestError::Missing)?;
        let kind = DocumentType::new(mdoc_mdl::MDL_DOCUMENT_TYPE)?;
        let ns = Namespace::new(mdoc_mdl::ISO_MDL_NAMESPACE)?;
        let age = ElementIdentifier::new("age_over_18")?;
        let fields = [RequestedElement::new(
            &age,
            RetentionIntent::TransactionOnly,
        )];
        let namespaces = [RequestedNamespace::new(&ns, &fields)?];
        let documents = [
            DisclosureRequest::new(&kind, &namespaces)?,
            DisclosureRequest::new(&kind, &namespaces)?,
        ];
        let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
        let encoded = encode_encryption_parameters(recipient.public_key_cbor(), Some(b"request"))?;
        let parameters = EncryptionParametersBytes::parse::<65536>(encoded.as_bytes())?;
        let metadata = [DocumentRequestInfo::with_response_encryption(
            &plan,
            Id::new(0),
            DocumentRequestOptions::default(),
            &parameters,
        )?];
        let information = RequestInformation::new(&plan, &metadata, None)?;
        let request = encode_device_request_with_info::<65536>(&information)?;
        let response = UnverifiedDeviceResponse::parse_with_encrypted_documents::<65536>(WIRE)?;
        let binding = BoundEncryptedDocuments::bind::<65536>(&request, &response, session, 0)?;
        let opened = recipient.open(&binding).map_err(|_| TestError::Missing)?;
        let encrypted = opened.document_at(0)?.ok_or(TestError::Missing)?;
        let plain = response.document_at(0)?.ok_or(TestError::Missing)?;
        assert!(encrypted.encrypted_group().is_some());
        assert!(plain.encrypted_group().is_none());
        let mdls = [MdlDocument::parse(&encrypted)?, MdlDocument::parse(&plain)?];
        let inputs = [
            prepare_ssi_issuer_input(&encrypted)?,
            prepare_ssi_issuer_input(&plain)?,
        ];
        let policy =
            create_profile::policy(ProfileKind::Edition2Draft, ProfilePurpose::Identification);
        let profiles = mdls
            .iter()
            .zip(&inputs)
            .map(|(mdl, input)| {
                verify_mdl_profile(
                    mdl,
                    input,
                    &policy,
                    holder::SUITES,
                    &UtcMdlPolicyClock::new(certificate::NOW),
                    &holder::Issuers,
                    &create_profile::Status::Good,
                    &NoDrivingConstraintRules,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let profiles = profiles.iter().collect::<Vec<_>>();
        let matches = [
            match_document_disclosures(&request, Id::new(0), &encrypted)?,
            match_document_disclosures(&request, Id::new(1), &plain)?,
        ];
        let associations = [&matches[0], &matches[1]];
        let groups = [&opened];
        let coverage = evaluate_opened_request_coverage(
            &request,
            &response,
            &groups,
            &associations,
            &[],
            RequestCoveragePolicy {
                unspecified_multiplicity: UnspecifiedMultiplicity::SingleDocument,
                response_reuse: ResponseReusePolicy::Forbid,
            },
        )?;
        assert_eq!(
            coverage.coverage().disposition(),
            RequestCoverageDisposition::Uncovered
        );
        with_authenticated_request_documents(
            &coverage,
            session,
            &ReallyMeCrypto,
            holder::authentication_policy(&certificate::Status::new(None), certificate::NOW),
            |proof| -> Result<(), TestError> {
                let policy = BatchAcceptancePolicy::default()
                    .with_age_requirement(BatchAgeRequirement::Positive)
                    .with_size_policy(BatchSizePolicy::ReportOnly);
                let assessment = assess_mdl_batch(&proof, &profiles, &policy)?;
                assert_eq!(
                    assessment.outcome().disposition.as_known(),
                    Some(BatchAcceptanceDisposition::Accepted)
                );
                assert!(assessment.accepted().is_some());
                assert_eq!(assessment.outcome().unique_document_count, 2);
                assert!(
                    assessment
                        .outcome()
                        .associations
                        .iter()
                        .all(|row| row.positive_age_target_count == 1
                            && row.uncovered_element_count == 0)
                );
                assert_eq!(
                    assessment
                        .authentication()
                        .structural()
                        .coverage()
                        .disposition(),
                    RequestCoverageDisposition::Uncovered
                );
                Ok(())
            },
        )?
    })
}
