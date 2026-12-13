// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason as Reason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentType, ElementIdentifier,
    HandoverCapture, IsoEncodingProfile, Namespace, ProximityHandoverMethod, RequestPlanProfile,
    RequestedElement, RequestedNamespace, ResponseDocument, RetentionIntent,
    UnverifiedDeviceResponse, UnverifiedProximityTranscript, encode_device_request,
    encode_proximity_transcript, match_document_disclosures, match_proximity_engagement,
};
use mdoc_crypto::{ReallyMeCrypto, Sign1Limits, Sign1Suite};
use mdoc_trust::{
    IssuerCertificateScope, IssuerTrustError, IssuerTrustErrorReason, SsiCertificateSignatures,
};
use mdoc_verifier::{
    AuthenticatedCoverageErrorReason, EncryptedIssuerVerification, ProximityDocumentVerification,
    RequestAuthenticationPolicy, RequestCoverageDisposition, RequestCoveragePolicy,
    RequestIssuerPolicy, ResponseReusePolicy, UnspecifiedMultiplicity, VerificationErrorReason,
    evaluate_opened_request_coverage, with_authenticated_request_coverage,
    with_authenticated_request_documents, with_verified_proximity_document,
};
use ssi_revocation::StatusCheckError;
use std::cell::Cell;

const RAW: &[u8] = include_bytes!("../seeds/session_setup/public-raw");
const SUITES: &[Sign1Suite] = &[Sign1Suite::Es256P256];
struct Issuers;
impl RequestIssuerPolicy for Issuers {
    fn scope(&self, _: &ResponseDocument<'_>) -> Result<IssuerCertificateScope, IssuerTrustError> {
        Ok(IssuerCertificateScope::MobileDrivingLicence)
    }
    fn configuration(
        &self,
        _: &ResponseDocument<'_>,
        _: u64,
    ) -> Result<ssi_trust::TrustConfig, IssuerTrustError> {
        let mut configuration = crate::exercise_issuer_trust::configuration()
            .map_err(|_| IssuerTrustErrorReason::ProviderContract)?;
        configuration.trust_roots = vec![
            ssi_x509::parse_cert_der(include_bytes!(
                "../../vectors/issuer-trust/profile-root.der"
            ))
            .map_err(|_| IssuerTrustErrorReason::ProviderContract)?,
        ];
        configuration.policy.require_positive_leaf_serial = true;
        Ok(configuration)
    }
}

/// Compare scoped aggregate authentication with independent single-document composition.
/// Selectors vary original profiles, reuse, required status and trusted time; all
/// arbitrary response bytes still traverse the retained actual wire/source models.
/// # Errors
/// Return fixed atomic-callback, owner, exact-reason or status invariants.
pub fn exercise_authenticated_coverage(input: &[u8]) -> Result<bool, InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(false);
    }
    let Some((&flags, bytes)) = input.split_first() else {
        return Ok(false);
    };
    let profile = if flags & 1 == 0 {
        IsoEncodingProfile::Iso2021
    } else {
        IsoEncodingProfile::Edition2Draft
    };
    let Ok(response) = UnverifiedDeviceResponse::parse::<4096>(bytes, profile) else {
        return Ok(false);
    };
    let Some(document) = response.document_at(0).map_err(|_| Reason::InvalidSchema)? else {
        return Ok(false);
    };
    let fixture =
        UnverifiedProximityTranscript::parse::<4096>(RAW, ProximityHandoverMethod::Qr, profile)
            .map_err(|_| Reason::InvalidSchema)?;
    let capture = HandoverCapture::qr();
    let handover = capture
        .encode::<4096>()
        .map_err(|_| Reason::InvalidSchema)?;
    let handover = handover.view(profile).map_err(|_| Reason::InvalidSchema)?;
    let context = match_proximity_engagement(fixture.engagement(), &capture, &handover)
        .map_err(|_| Reason::InvalidSchema)?;
    let transcript = encode_proximity_transcript::<4096>(&context, fixture.reader_key())
        .map_err(|_| Reason::InvalidSchema)?;
    let kind = DocumentType::new("org.iso.18013.5.1.mDL").map_err(|_| Reason::InvalidSchema)?;
    let ns = Namespace::new("n").map_err(|_| Reason::InvalidSchema)?;
    let element = ElementIdentifier::new(if flags & 128 == 0 {
        "age_over_21"
    } else {
        "age_over_18"
    })
    .map_err(|_| Reason::InvalidSchema)?;
    let elements = [RequestedElement::new(
        &element,
        RetentionIntent::TransactionOnly,
    )];
    let namespaces = [RequestedNamespace::new(&ns, &elements).map_err(|_| Reason::InvalidSchema)?];
    let requests = [
        DisclosureRequest::new(&kind, &namespaces).map_err(|_| Reason::InvalidSchema)?,
        DisclosureRequest::new(&kind, &namespaces).map_err(|_| Reason::InvalidSchema)?,
    ];
    let count = if flags & 16 == 0 { 1 } else { 2 };
    let plan = DeviceRequestPlan::new(
        if profile == IsoEncodingProfile::Iso2021 {
            RequestPlanProfile::Iso2021
        } else {
            RequestPlanProfile::Edition2Draft
        },
        requests.get(..count).ok_or(Reason::InvalidSchema)?,
        None,
    )
    .map_err(|_| Reason::InvalidSchema)?;
    let request = encode_device_request::<4096>(&plan).map_err(|_| Reason::InvalidSchema)?;
    let Ok(first) = match_document_disclosures(&request, DocumentRequestId::new(0), &document)
    else {
        return Ok(false);
    };
    let second = if count == 2 {
        Some(
            match_document_disclosures(&request, DocumentRequestId::new(1), &document)
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let mut associations = vec![&first];
    if let Some(second) = second.as_ref() {
        associations.push(second);
    }
    if flags & 32 != 0 {
        associations.push(&first);
    }
    if flags & 64 != 0 {
        associations.clear();
    }
    let coverage = evaluate_opened_request_coverage(
        &request,
        &response,
        &[],
        &associations,
        &[],
        RequestCoveragePolicy {
            unspecified_multiplicity: UnspecifiedMultiplicity::SingleDocument,
            response_reuse: ResponseReusePolicy::Allow,
        },
    );
    let Ok(coverage) = coverage else {
        return Ok(false);
    };
    let status = crate::exercise_issuer_trust::Status {
        reason: match flags & 6 {
            0 => None,
            2 => Some(StatusCheckError::Revoked),
            _ => Some(StatusCheckError::Unavailable),
        },
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let now = if flags & 8 == 0 {
        1_700_000_200
    } else {
        1_700_007_200
    };
    let single_failure = with_verified_proximity_document(
        &document,
        &transcript,
        &ReallyMeCrypto,
        ProximityDocumentVerification {
            issuer: EncryptedIssuerVerification {
                now,
                scope: IssuerCertificateScope::MobileDrivingLicence,
                certificate_signatures: &SsiCertificateSignatures,
                certificate_status: &status,
            },
            device_suites: SUITES,
            device_limits: Sign1Limits::default(),
        },
        None,
        |signed| Issuers.configuration(&document, signed),
        |_, _| (),
    )
    .err()
    .map(|error| error.reason());
    let expected = if coverage.coverage().disposition() != RequestCoverageDisposition::Covered {
        Some(VerificationErrorReason::AuthenticatedCoverage(
            AuthenticatedCoverageErrorReason::CoverageIncomplete,
        ))
    } else {
        single_failure
    };
    status.calls.set(0);
    status.time.set(0);
    let invoked = Cell::new(false);
    let result = with_authenticated_request_coverage(
        &coverage,
        &transcript,
        &ReallyMeCrypto,
        RequestAuthenticationPolicy {
            now,
            certificate_signatures: &SsiCertificateSignatures,
            certificate_status: &status,
            issuers: &Issuers,
            device_suites: SUITES,
            device_limits: Sign1Limits::default(),
            reader_key: None,
        },
        |proof| {
            invoked.set(true);
            proof.unique_document_count() == 1
                && proof.associations().count() == count
                && proof
                    .associations()
                    .all(|association| core::ptr::eq(association.source().document(), &document))
        },
    );
    if result.as_ref().err().map(|error| error.reason()) != expected
        || invoked.get() != result.is_ok()
    {
        return Err(Reason::RejectionReason.into());
    }
    if let Ok(valid) = result
        && (!valid
            || status.reason.is_some()
            || status.calls.get() != 1
            || status.time.get() != now)
    {
        return Err(Reason::BytePreservation.into());
    }
    status.calls.set(0);
    status.time.set(0);
    invoked.set(false);
    let mapping = matches!(
        coverage.coverage().disposition(),
        RequestCoverageDisposition::Covered | RequestCoverageDisposition::Uncovered
    ) && coverage
        .coverage()
        .documents()
        .all(|value| value.associated_document_count() > 0);
    let expected = if mapping {
        single_failure
    } else {
        Some(VerificationErrorReason::AuthenticatedCoverage(
            AuthenticatedCoverageErrorReason::MappingIncomplete,
        ))
    };
    let result = with_authenticated_request_documents(
        &coverage,
        &transcript,
        &ReallyMeCrypto,
        RequestAuthenticationPolicy {
            now,
            certificate_signatures: &SsiCertificateSignatures,
            certificate_status: &status,
            issuers: &Issuers,
            device_suites: SUITES,
            device_limits: Sign1Limits::default(),
            reader_key: None,
        },
        |proof| {
            invoked.set(true);
            proof.evaluated_at() == now
                && proof.unique_document_count() == 1
                && proof.associations().count() == count
                && core::ptr::eq(proof.structural(), &coverage)
                && core::ptr::eq(proof.transcript(), &transcript)
                && proof
                    .associations()
                    .all(|value| core::ptr::eq(value.source().document(), &document))
        },
    );
    if result.as_ref().err().map(|error| error.reason()) != expected
        || invoked.get() != result.is_ok()
    {
        return Err(Reason::RejectionReason.into());
    }
    if let Ok(valid) = result {
        if !valid || status.reason.is_some() || status.calls.get() != 1 || status.time.get() != now
        {
            return Err(Reason::BytePreservation.into());
        }
        return Ok(true);
    }
    Ok(false)
}
