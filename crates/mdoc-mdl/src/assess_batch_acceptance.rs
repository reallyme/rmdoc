// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_batch_work::{Work, count, increment, reserved};
use crate::{
    BatchAcceptanceErrorReason as Reason, MdlBatchAssessment, MdlProfileReceipt, ProfileError,
};
use mdoc_verifier::{AuthenticatedRequestDocuments, ResponseSizeAssessment};
use rmdoc_proto::v1::{
    BatchAcceptanceDisposition as Disposition, BatchAcceptanceOutcome, BatchAcceptancePolicy,
    BatchAgeRequirement, BatchAssociationAcceptance, BatchDocumentAcceptance,
    BatchDocumentDisposition as DocumentDisposition, BatchResponseSize, BatchSizePolicy,
};
use zeroize::Zeroizing;

/// Evaluate every selected mDL instance under a schema-owned application policy.
/// `profiles` follows the original explicit association order. Each receipt must
/// retain that association's actual document view and trusted evaluation snapshot.
/// Reusing a document preserves its received source. Each assigned instance must
/// cover the request independently. Partial documents never merge.
///
/// Exact original mappings, mandatory routes, issuer filters and all cryptographic
/// proofs have already passed in `authentication`. Safe age equivalence uses only
/// the existing original-request/profile/session binding, including every member
/// of one complete declared alternative set. No received ISO bytes are rewritten.
/// The result distinguishes disclosure completeness from positive age admission.
/// It cannot prove that the supplied request was delivered, consent or liveness.
/// # Errors
/// Return fixed policy, actual-source/snapshot, inference, allocation or work failures.
pub fn assess_mdl_batch<'a>(
    authentication: &'a AuthenticatedRequestDocuments<'a>,
    profiles: &'a [&'a MdlProfileReceipt<'a>],
    policy: &'a BatchAcceptancePolicy,
) -> Result<MdlBatchAssessment<'a>, ProfileError> {
    let positive = match policy.age_requirement.as_known() {
        Some(BatchAgeRequirement::Answered) => false,
        Some(BatchAgeRequirement::Positive) => true,
        _ => return Err(Reason::InvalidPolicy.into()),
    };
    let reject_size = match policy.size_policy.as_known() {
        Some(BatchSizePolicy::ReportOnly) => false,
        Some(BatchSizePolicy::RejectExceededHint) => true,
        _ => return Err(Reason::InvalidPolicy.into()),
    };
    let structural = authentication.structural().coverage();
    if profiles.len() != structural.associations().len() {
        return Err(Reason::ProfileSetMismatch.into());
    }
    let mut certificates: Vec<(
        &mdoc_trust::SsiIssuerTrustContext,
        mdoc_trust::MdlIssuerCertificateProfile<'_>,
    )> = Vec::new();
    certificates
        .try_reserve_exact(authentication.unique_document_count())
        .map_err(|_| crate::MdlErrorReason::AllocationFailed)?;
    // Check all immutable evidence owners before publishing any application result.
    // Reused associations share an actual issuer context; check its original
    // fields once rather than reparsing a certificate for each alias.
    for (association, profile) in authentication.associations().zip(profiles) {
        if !core::ptr::eq(
            association.source().document(),
            profile.claims().mdl().document(),
        ) || profile.evaluated_at() != authentication.evaluated_at()
        {
            return Err(Reason::ProfileSetMismatch.into());
        }
        let context = association
            .content()
            .authenticated_mso()
            .owner()
            .issuer()
            .context();
        let index = if let Some(index) = certificates
            .iter()
            .position(|(owner, _)| core::ptr::eq(*owner, context))
        {
            index
        } else {
            if certificates.len() >= authentication.unique_document_count() {
                return Err(crate::MdlErrorReason::ProviderContract.into());
            }
            let certificate = mdoc_trust::verify_mdl_issuer_certificate_profile(
                context,
                association
                    .source()
                    .document()
                    .response()
                    .encoding_profile(),
            )?;
            let index = certificates.len();
            certificates.push((context, certificate));
            index
        };
        let (_, certificate) = certificates
            .get(index)
            .ok_or(crate::MdlErrorReason::ProviderContract)?;
        let subject = profile.claims().issuer_profile().subject();
        if subject.country()? != certificate.signer().country()?
            || subject.certificate_jurisdiction()?
                != certificate.signer().certificate_jurisdiction()?
        {
            return Err(Reason::ProfileSetMismatch.into());
        }
    }
    let mut work = Work::new();
    let mut associations = reserved::<BatchAssociationAcceptance>(profiles.len())?;
    let mut selected = reserved::<[bool; mdoc_core::MAX_DISCLOSURE_MATCH_FIELDS]>(profiles.len())?;
    for (index, (association, profile)) in authentication.associations().zip(profiles).enumerate() {
        let mut fields = Zeroizing::new([false; mdoc_core::MAX_DISCLOSURE_MATCH_FIELDS]);
        associations.push(crate::evaluate_batch_elements::evaluate(
            index,
            &association,
            profile,
            &mut work,
            &mut fields,
        )?);
        selected.push(*fields);
    }
    let mut documents =
        reserved::<BatchDocumentAcceptance>(structural.request().plan().documents().len())?;
    for original in structural.documents() {
        let size = Zeroizing::new(match original.response_size_assessment() {
            ResponseSizeAssessment::Unspecified => BatchResponseSize::Unspecified,
            ResponseSizeAssessment::WithinHint => BatchResponseSize::WithinHint,
            ResponseSizeAssessment::ExceedsHint => BatchResponseSize::ExceedsHint,
        });
        let size_rejected = reject_size && *size == BatchResponseSize::ExceedsHint;
        let mut row = BatchDocumentAcceptance {
            request_id: original.request_id().value(),
            associated_document_count: count(original.associated_document_count())?,
            response_size: (*size).into(),
            ..Default::default()
        };
        let mut state = Zeroizing::new(DocumentDisposition::Accepted);
        for association in associations
            .iter()
            .filter(|entry| entry.request_id == row.request_id)
        {
            work.charge(1)?;
            if association.uncovered_element_count > 0 {
                *state = DocumentDisposition::Uncovered;
            } else if positive && association.age_not_established_count > 0 {
                if *state != DocumentDisposition::Uncovered {
                    *state = DocumentDisposition::AgeNotEstablished;
                }
            } else if !size_rejected {
                increment(&mut row.accepted_document_count)?;
            }
        }
        row.disposition = if !original.required() {
            DocumentDisposition::NotSelected
        } else if *state != DocumentDisposition::Accepted {
            *state
        } else if size_rejected {
            DocumentDisposition::ResponseSizeRejected
        } else {
            DocumentDisposition::Accepted
        }
        .into();
        documents.push(row);
    }
    let disposition = Zeroizing::new(
        if documents
            .iter()
            .any(|row| row.disposition.as_known() == Some(DocumentDisposition::Uncovered))
        {
            Disposition::Uncovered
        } else if documents
            .iter()
            .any(|row| row.disposition.as_known() == Some(DocumentDisposition::AgeNotEstablished))
        {
            Disposition::AgeNotEstablished
        } else if documents.iter().any(|row| {
            row.disposition.as_known() == Some(DocumentDisposition::ResponseSizeRejected)
        }) {
            Disposition::ResponseSizeRejected
        } else {
            Disposition::Accepted
        },
    );
    Ok(MdlBatchAssessment {
        authentication,
        profiles,
        policy,
        selected,
        outcome: BatchAcceptanceOutcome {
            disposition: (*disposition).into(),
            unique_document_count: count(authentication.unique_document_count())?,
            documents: core::mem::take(&mut *documents).into(),
            associations: core::mem::take(&mut *associations).into(),
        },
    })
}
