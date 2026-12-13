// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthenticatedCoverageErrorReason as Reason, OpenedRequestCoverage, RequestAuthenticationPolicy,
    RequestCoverageDisposition, SsiMsoContentBindings, VerificationError, VerificationErrorReason,
    authenticate_ssi_issuer_with_trust, bind_ssi_authenticated_mso, prepare_ssi_issuer_input,
    verify_ssi_mso_content_bindings,
};
use mdoc_core::{MAX_RESPONSE_DOCUMENTS, ResponseDocument};
use mdoc_crypto::Sha2DigestProvider;
use mdoc_trust::{IssuerCertificateScope, SsiIssuerTrustContext};

const MAX_AUTHENTICATED_DOCUMENTS: usize = MAX_RESPONSE_DOCUMENTS;

pub(crate) fn with_issuer_documents<P: Sha2DigestProvider, K, R>(
    coverage: &OpenedRequestCoverage<'_>,
    provider: &P,
    policy: &RequestAuthenticationPolicy<'_, K>,
    consume: impl for<'a> FnOnce(
        &'a [&'a ResponseDocument<'a>],
        &'a [SsiMsoContentBindings<'a, SsiIssuerTrustContext>],
        &'a [usize],
    ) -> Result<R, VerificationError>,
) -> Result<R, VerificationError> {
    let structural = coverage.coverage();
    if !matches!(
        structural.disposition(),
        RequestCoverageDisposition::Covered
            | RequestCoverageDisposition::PendingIssuerFilters
            | RequestCoverageDisposition::Uncovered
    ) || structural.missing_mandatory_use_cases() != 0
        || (structural.request().plan().use_cases().is_some() && structural.selections().is_empty())
        || structural
            .documents()
            .any(|document| document.required() && document.associated_document_count() == 0)
    {
        return Err(Reason::MappingIncomplete.into());
    }
    let mut documents = reserved(MAX_AUTHENTICATED_DOCUMENTS)?;
    let mut indices = reserved(structural.associations().len())?;
    for association in structural.associations() {
        let document = association.document();
        let index = if let Some(index) = documents
            .iter()
            .position(|candidate| same_source(candidate, document))
        {
            index
        } else {
            if documents.len() >= MAX_AUTHENTICATED_DOCUMENTS {
                return Err(crate::RequestCoverageErrorReason::ResourceLimit.into());
            }
            let index = documents.len();
            documents.push(document);
            index
        };
        indices.push(index);
    }
    // Finish each owning arena before creating borrows into it. Subsequent
    // arenas never mutate or relocate their parents, and drop in reverse order.
    let mut inputs = reserved(documents.len())?;
    for document in &documents {
        inputs.push(prepare_ssi_issuer_input(document)?);
    }
    let mut issuers = reserved(inputs.len())?;
    for input in &inputs {
        let document = input.document();
        let scope = policy
            .issuers
            .scope(document)
            .map_err(VerificationErrorReason::IssuerCertificateTrust)?;
        let issuer = authenticate_ssi_issuer_with_trust(
            input,
            policy.now,
            scope,
            |signed| policy.issuers.configuration(document, signed),
            policy.certificate_signatures,
            policy.certificate_status,
        )?;
        if scope == IssuerCertificateScope::MobileDrivingLicence {
            mdoc_trust::verify_mdl_issuer_certificate_profile(
                issuer.context(),
                document.response().encoding_profile(),
            )?;
        }
        issuers.push(issuer);
    }
    let mut bindings = reserved(issuers.len())?;
    for issuer in &issuers {
        bindings.push(bind_ssi_authenticated_mso(issuer)?);
    }
    let mut views = reserved(bindings.len())?;
    for binding in &bindings {
        views.push(binding.view()?);
    }
    let mut contents = reserved(views.len())?;
    for view in &views {
        contents.push(verify_ssi_mso_content_bindings(provider, view)?);
    }
    consume(&documents, &contents, &indices)
}

fn same_source(first: &&ResponseDocument<'_>, second: &ResponseDocument<'_>) -> bool {
    core::ptr::eq(first.response(), second.response())
        && first.position() == second.position()
        && core::ptr::eq(first.as_encoded(), second.as_encoded())
        && match (first.encrypted_group(), second.encrypted_group()) {
            (None, None) => true,
            (Some(first), Some(second)) => core::ptr::eq(first, second),
            _ => false,
        }
}

pub(crate) fn reserved<T>(count: usize) -> Result<Vec<T>, VerificationError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| VerificationErrorReason::AllocationFailed)?;
    Ok(values)
}
