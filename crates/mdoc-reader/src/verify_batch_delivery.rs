// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_batch_error::BatchOperationError as Error;
use crate::{BatchVerificationProviders, DeliveredReaderResponse, bind_delivered_mdl_batch};
use mdoc_core::{
    BoundEncryptedDocuments, DocumentRequestId, MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES,
    MAX_RESPONSE_DOCUMENTS, match_document_disclosures,
};
use mdoc_crypto::{
    DetachedMac0Provider, DetachedSign1Provider, HkdfSha256Provider, Mac256Key,
    P256KeyAgreementProvider, Sha2DigestProvider,
};
use mdoc_mdl::{
    MdlCredentialStatusProvider, MdlDocument, MdlDrivingConstraintPolicy, MdlIssuerTrustProvider,
    assess_mdl_batch, verify_mdl_profile,
};
use mdoc_proximity::{SessionControl, SessionError};
use mdoc_verifier::{
    RequestAuthenticationPolicy, RequestCoveragePolicy, UseCaseSelection,
    evaluate_opened_request_coverage, prepare_ssi_issuer_input,
    with_authenticated_request_documents,
};
use rmdoc_proto_codec::v1::{
    DocumentAbsenceReason, VerifyBatchRequest, batch_source_association::Source,
    verify_batch_response::Outcome,
};

#[allow(
    clippy::too_many_arguments,
    reason = "original delivery, generated command and independent trusted capabilities retain separate owners"
)]
pub(crate) fn verify<P, T, S, C>(
    delivery: &DeliveredReaderResponse<'_>,
    command: &VerifyBatchRequest,
    providers: &BatchVerificationProviders<'_, T, S, C>,
    policy: RequestCoveragePolicy,
    crypto: &P,
    reader_key: Option<&P::KeyPair>,
    now: u64,
    control: &mut dyn SessionControl,
) -> Result<Outcome, Error>
where
    P: P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
    T: MdlIssuerTrustProvider,
    S: MdlCredentialStatusProvider,
    C: MdlDrivingConstraintPolicy,
{
    check(control)?;
    let response = delivery.response();
    if response.document_count() == 0 && response.encrypted_document_count() == 0 {
        control
            .check()
            .map_err(SessionError::from)
            .map_err(crate::ExchangeError::from)?;
        return Ok(Outcome::NoDocuments(
            DocumentAbsenceReason::NotDisclosed.into(),
        ));
    }
    let mut bindings = reserved(response.encrypted_document_count())?;
    for index in 0..response.encrypted_document_count() {
        bindings.push(BoundEncryptedDocuments::bind::<
            MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES,
        >(
            delivery.request(),
            response,
            delivery.transcript(),
            index,
        )?);
    }
    let mut openings = reserved(bindings.len())?;
    for binding in &bindings {
        check(control)?;
        let key = providers
            .recipients
            .iter()
            .find(|entry| entry.request_id == binding.group().request_id())
            .ok_or(Error::Mapping)?;
        openings.push(key.key.open(binding)?);
    }
    let opening_refs = references(&openings)?;
    let mut documents = reserved(MAX_RESPONSE_DOCUMENTS)?;
    for index in 0..response.document_count() {
        documents.push(response.document_at(index)?.ok_or(Error::Mapping)?);
    }
    for opened in &openings {
        for index in 0..opened.view()?.document_count() {
            if documents.len() >= MAX_RESPONSE_DOCUMENTS {
                return Err(Error::Resource);
            }
            documents.push(opened.document_at(index)?.ok_or(Error::Mapping)?);
        }
    }
    let resolved =
        if crate::prepare_batch_command::automatic(command).map_err(|_| Error::Mapping)? {
            Some(crate::resolve_batch_associations::resolve(
                command,
                delivery.request(),
                &documents,
            )?)
        } else {
            None
        };
    let associations = match resolved.as_ref() {
        Some(values) => values.as_slice(),
        None => &command.associations[..],
    };
    let mut matches = reserved(associations.len())?;
    let mut indices = reserved(associations.len())?;
    for association in associations {
        let index = documents
            .iter()
            .position(
                |document| match (association.source.as_ref(), document.encrypted_group()) {
                    (Some(Source::PlainDocumentIndex(position)), None) => {
                        usize::try_from(*position).ok() == Some(document.position())
                    }
                    (Some(Source::Encrypted(source)), Some(group)) => {
                        usize::try_from(source.group_index).ok() == Some(group.position())
                            && usize::try_from(source.document_index).ok()
                                == Some(document.position())
                    }
                    _ => false,
                },
            )
            .ok_or(Error::Mapping)?;
        indices.push(index);
        matches.push(match_document_disclosures(
            delivery.request(),
            DocumentRequestId::new(association.request_id),
            documents.get(index).ok_or(Error::Mapping)?,
        )?);
    }
    let match_refs = references(&matches)?;
    let mut routes = reserved(command.routes.len())?;
    for route in &command.routes {
        routes.push(UseCaseSelection::new(
            delivery.request(),
            usize::try_from(route.use_case_index).map_err(|_| Error::Mapping)?,
            usize::try_from(route.document_set_index).map_err(|_| Error::Mapping)?,
        )?);
    }
    let coverage = evaluate_opened_request_coverage(
        delivery.request(),
        response,
        &opening_refs,
        &match_refs,
        &routes,
        policy,
    )?;
    let mut mdls = reserved(documents.len())?;
    let mut inputs = reserved(documents.len())?;
    for document in &documents {
        mdls.push(MdlDocument::parse(document)?);
        inputs.push(prepare_ssi_issuer_input(document)?);
    }
    with_authenticated_request_documents(
        &coverage,
        delivery.transcript(),
        crypto,
        RequestAuthenticationPolicy {
            now,
            certificate_signatures: providers.certificate_signatures,
            certificate_status: providers.certificate_status,
            issuers: providers.issuers,
            device_suites: providers.device_suites,
            device_limits: providers.device_limits,
            reader_key,
        },
        |authentication| -> Result<Outcome, Error> {
            let clock =
                crate::bind_profile_calendar::CapturedProfileClock::new(now, providers.calendar);
            // Reuse only an identical actual source and immutable policy owner.
            // An alias must not repeat network/status/signature work or create a
            // different freshness observation for the same transaction snapshot.
            let mut owners: Vec<(usize, &mdoc_mdl::MdlProfilePolicy<'_>)> =
                reserved(indices.len())?;
            let mut profile_indices = reserved(indices.len())?;
            for (association, index) in associations.iter().zip(&indices) {
                check(control)?;
                let request_index =
                    usize::try_from(association.request_id).map_err(|_| Error::Mapping)?;
                let policy = *providers
                    .profiles
                    .get(request_index)
                    .ok_or(Error::Mapping)?;
                let selected = if let Some(found) = owners
                    .iter()
                    .position(|(source, owner)| source == index && core::ptr::eq(*owner, policy))
                {
                    found
                } else {
                    let next = owners.len();
                    owners.push((*index, policy));
                    next
                };
                profile_indices.push(selected);
            }
            let mut profiles = reserved(owners.len())?;
            for (index, profile) in &owners {
                check(control)?;
                profiles.push(verify_mdl_profile(
                    mdls.get(*index).ok_or(Error::Mapping)?,
                    inputs.get(*index).ok_or(Error::Mapping)?,
                    profile,
                    providers.issuer_suites,
                    &clock,
                    providers.profile_trust,
                    providers.credential_status,
                    providers.driving_rules,
                )?);
            }
            let mut profile_refs = reserved(profile_indices.len())?;
            for index in &profile_indices {
                profile_refs.push(profiles.get(*index).ok_or(Error::Mapping)?);
            }
            let assessment = assess_mdl_batch(
                &authentication,
                &profile_refs,
                command.acceptance.as_option().ok_or(Error::Mapping)?,
            )?;
            let mut result = rmdoc_proto_codec::v1::VerifiedBatchAssessment::default();
            if let Some(accepted) = assessment.accepted() {
                let delivered = bind_delivered_mdl_batch(delivery, accepted, control)?;
                result.associations = crate::create_batch_outcome::project(&delivered)?.into();
            }
            result.acceptance = assessment.into_protobuf().into();
            // A slow profile/status provider or output projection cannot bypass cancellation.
            control
                .check()
                .map_err(SessionError::from)
                .map_err(crate::ExchangeError::from)?;
            Ok(Outcome::Assessed(result))
        },
    )?
}

pub(crate) fn reserved<T>(count: usize) -> Result<Vec<T>, Error> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| Error::Resource)?;
    Ok(values)
}

fn references<T>(values: &[T]) -> Result<Vec<&T>, Error> {
    let mut refs = reserved(values.len())?;
    refs.extend(values.iter());
    Ok(refs)
}

fn check(control: &mut dyn SessionControl) -> Result<(), Error> {
    control
        .check()
        .map_err(SessionError::from)
        .map_err(crate::ExchangeError::from)
        .map_err(Error::from)
}
