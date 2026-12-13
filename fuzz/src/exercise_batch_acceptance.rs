// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::create_batch_issuer::Issuers;
use crate::{InvariantError, InvariantReason as Reason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentElementAlternatives, DocumentRequestId as Id,
    DocumentRequestInfo, DocumentRequestOptions, DocumentType, ElementAlternativeRule,
    ElementAlternativeSet, ElementIdentifier, ElementReference, HandoverCapture,
    IsoEncodingProfile, Namespace, ProximityHandoverMethod, RequestInformation, RequestPlanProfile,
    RequestedElement, RequestedNamespace, RetentionIntent, UnverifiedDeviceResponse,
    UnverifiedProximityTranscript, encode_device_request_with_info, encode_proximity_transcript,
    match_document_disclosures, match_proximity_engagement,
};
use mdoc_crypto::{ReallyMeCrypto, Sign1Limits, Sign1Suite};
use mdoc_mdl::{
    AuthenticatedMdlClaims, BatchAcceptanceDisposition as Disposition, BatchAcceptanceErrorReason,
    BatchAcceptancePolicy, BatchAgeRequirement as Age, BatchSizePolicy as Size,
    CredentialFreshnessPolicy, CredentialStatusEvidence, EvidenceWindow, ISO_MDL_NAMESPACE as NS,
    MDL_DOCUMENT_TYPE as DOC, MdlCredentialStatusProvider, MdlDocument, MdlProfilePolicy,
    NoDrivingConstraintRules, ProfileErrorReason, ProfileKind, ProfilePurpose,
    ProfileTrustErrorReason, UtcMdlPolicyClock, assess_mdl_batch, verify_mdl_profile,
};
use mdoc_trust::SsiCertificateSignatures;
use mdoc_verifier::{
    RequestAuthenticationPolicy, RequestCoveragePolicy, ResponseReusePolicy,
    UnspecifiedMultiplicity, evaluate_opened_request_coverage, prepare_ssi_issuer_input,
    with_authenticated_request_documents,
};
use std::cell::Cell;
const NOW: u64 = 1_700_000_200;
const RAW: &[u8] = include_bytes!("../seeds/session_setup/public-raw");
const SUITES: &[Sign1Suite] = &[Sign1Suite::Es256P256];
struct Status(bool);
impl MdlCredentialStatusProvider for Status {
    fn credential_status(
        &self,
        _: &AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<CredentialStatusEvidence, ProfileTrustErrorReason> {
        if self.0 {
            return Ok(CredentialStatusEvidence::revoked());
        }
        Ok(CredentialStatusEvidence::good(
            EvidenceWindow::new(
                now.checked_sub(1)
                    .ok_or(ProfileTrustErrorReason::Contract)?,
                now,
                now.checked_add(600)
                    .ok_or(ProfileTrustErrorReason::Contract)?,
            )
            .map_err(|_| ProfileTrustErrorReason::Contract)?,
        ))
    }
}
/// Exercise actual authenticated batches against a separate inequality/count oracle.
/// Arbitrary response bytes still pass issuer, profile/status, digest and device
/// proof before the application assessment. No supplied flag constructs evidence.
/// # Errors
/// Return fixed source, result, rejection, retention or atomic-owner invariants.
pub fn exercise_batch_acceptance(input: &[u8]) -> Result<bool, InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES || input.len() < 3 {
        return Ok(false);
    }
    let (controls, bytes) = input.split_at(3);
    let flags = controls[0];
    let query = controls[1] % 100;
    let second_query = controls[2] % 100;
    let draft = flags & 1 != 0;
    let alternative = draft && flags & 128 != 0;
    let encoding = if draft {
        IsoEncodingProfile::Edition2Draft
    } else {
        IsoEncodingProfile::Iso2021
    };
    let Ok(response) = UnverifiedDeviceResponse::parse::<4096>(bytes, encoding) else {
        return Ok(false);
    };
    // Wire parsing preserves syntactically valid unsupported major versions.
    // Reject them before matcher failures can be mistaken for oracle defects;
    // unknown minor versions still exercise the full authenticated batch path.
    if response.version().ensure_supported_major().is_err() {
        return Ok(false);
    }
    let Some(document) = response.document_at(0).map_err(|_| Reason::InvalidSchema)? else {
        return Ok(false);
    };
    let Ok(mdl) = MdlDocument::parse(&document) else {
        return Ok(false);
    };
    let Ok(issuer) = prepare_ssi_issuer_input(&document) else {
        return Ok(false);
    };
    let profile_policy = MdlProfilePolicy::new(
        if draft {
            ProfileKind::Edition2Draft
        } else {
            ProfileKind::Iso2021
        },
        ProfilePurpose::Identification,
        60,
        CredentialFreshnessPolicy::RequireStatus {
            max_age_seconds: 60,
        },
    );
    let Ok(profile) = verify_mdl_profile(
        &mdl,
        &issuer,
        &profile_policy,
        SUITES,
        &UtcMdlPolicyClock::new(NOW),
        &Issuers,
        &Status(flags & 16 != 0),
        &NoDrivingConstraintRules,
    ) else {
        return Ok(false);
    };
    let raw =
        UnverifiedProximityTranscript::parse::<4096>(RAW, ProximityHandoverMethod::Qr, encoding)
            .map_err(|_| Reason::InvalidSchema)?;
    let capture = HandoverCapture::qr();
    let handover = capture
        .encode::<4096>()
        .map_err(|_| Reason::InvalidSchema)?;
    let handover = handover.view(encoding).map_err(|_| Reason::InvalidSchema)?;
    let context = match_proximity_engagement(raw.engagement(), &capture, &handover)
        .map_err(|_| Reason::InvalidSchema)?;
    let transcript = encode_proximity_transcript::<4096>(&context, raw.reader_key())
        .map_err(|_| Reason::InvalidSchema)?;
    let kind = DocumentType::new(DOC).map_err(|_| Reason::InvalidSchema)?;
    let ns = Namespace::new(NS).map_err(|_| Reason::InvalidSchema)?;
    let first_name = format!("age_over_{query:02}");
    let second_name = format!("age_over_{second_query:02}");
    let age = ElementIdentifier::new(&first_name).map_err(|_| Reason::InvalidSchema)?;
    let other = ElementIdentifier::new(&second_name).map_err(|_| Reason::InvalidSchema)?;
    let height = ElementIdentifier::new("height").map_err(|_| Reason::InvalidSchema)?;
    let expiry = ElementIdentifier::new("expiry_date").map_err(|_| Reason::InvalidSchema)?;
    let fields = [RequestedElement::new(
        if alternative { &height } else { &age },
        RetentionIntent::TransactionOnly,
    )];
    let second = [RequestedElement::new(
        &other,
        RetentionIntent::TransactionOnly,
    )];
    let namespaces = [
        [RequestedNamespace::new(&ns, &fields).map_err(|_| Reason::InvalidSchema)?],
        [RequestedNamespace::new(&ns, &second).map_err(|_| Reason::InvalidSchema)?],
    ];
    let documents = [
        DisclosureRequest::new(&kind, &namespaces[0]).map_err(|_| Reason::InvalidSchema)?,
        DisclosureRequest::new(&kind, &namespaces[1]).map_err(|_| Reason::InvalidSchema)?,
    ];
    let count = if flags & 4 == 0 { 1 } else { 2 };
    let plan = DeviceRequestPlan::new(
        if draft {
            RequestPlanProfile::Edition2Draft
        } else {
            RequestPlanProfile::Iso2021
        },
        documents.get(..count).ok_or(Reason::InvalidSchema)?,
        None,
    )
    .map_err(|_| Reason::InvalidSchema)?;
    let source = ElementReference::new(&ns, &height);
    let members = [
        ElementReference::new(&ns, &age),
        ElementReference::new(&ns, &expiry),
    ];
    let sets = [ElementAlternativeSet::new(&members).map_err(|_| Reason::InvalidSchema)?];
    let rules = if alternative {
        Some(
            ElementAlternativeRule::new(&documents[0], &source, &sets)
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let alternatives = if alternative {
        Some(
            DocumentElementAlternatives::new(&plan, Id::new(0), rules.as_slice())
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let metadata = if let Some(alternatives) = alternatives.as_ref() {
        Some(
            DocumentRequestInfo::new(
                &plan,
                Id::new(0),
                DocumentRequestOptions {
                    alternatives: Some(alternatives),
                    ..Default::default()
                },
            )
            .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let information = RequestInformation::new(&plan, metadata.as_slice(), None)
        .map_err(|_| Reason::InvalidSchema)?;
    let request =
        encode_device_request_with_info::<4096>(&information).map_err(|_| Reason::InvalidSchema)?;
    let first = match_document_disclosures(&request, Id::new(0), &document)
        .map_err(|_| Reason::InvalidSchema)?;
    let second = if count == 2 {
        Some(
            match_document_disclosures(&request, Id::new(1), &document)
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let mut associations = vec![&first];
    if let Some(second) = second.as_ref() {
        associations.push(second);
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
    let profiles = if flags & 32 != 0 {
        vec![]
    } else {
        vec![&profile; count]
    };
    let policy = BatchAcceptancePolicy::default()
        .with_age_requirement(if flags & 64 != 0 {
            Age::Unspecified
        } else if flags & 2 == 0 {
            Age::Answered
        } else {
            Age::Positive
        })
        .with_size_policy(Size::ReportOnly);
    let status = crate::exercise_issuer_trust::Status {
        reason: None,
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let result = with_authenticated_request_documents(
        &coverage,
        &transcript,
        &ReallyMeCrypto,
        RequestAuthenticationPolicy {
            now: NOW
                .checked_add(u64::from(flags & 8 != 0))
                .ok_or(Reason::InvalidSchema)?,
            certificate_signatures: &SsiCertificateSignatures,
            certificate_status: &status,
            issuers: &Issuers,
            device_suites: SUITES,
            device_limits: Sign1Limits::default(),
            reader_key: None,
        },
        |authentication| -> Result<bool, InvariantError> {
            let actual = assess_mdl_batch(&authentication, &profiles, &policy);
            if flags & 64 != 0 || flags & 40 != 0 {
                let expected = if flags & 64 != 0 {
                    BatchAcceptanceErrorReason::InvalidPolicy
                } else {
                    BatchAcceptanceErrorReason::ProfileSetMismatch
                };
                if actual.err().map(|e| e.reason())
                    != Some(ProfileErrorReason::BatchAcceptance(expected))
                {
                    return Err(Reason::RejectionReason.into());
                }
                return Ok(false);
            }
            let actual = actual.map_err(|_| Reason::InvalidSchema)?;
            let mut uncovered = false;
            let mut negative = false;
            for (index, query) in [query, second_query].iter().take(count).enumerate() {
                let mut positive = false;
                let mut below = false;
                for claim in first.disclosures().filter(|field| field.namespace() == NS) {
                    let Some(digits) = claim.identifier().strip_prefix("age_over_") else {
                        continue;
                    };
                    let Ok(threshold) = digits.parse::<u8>() else {
                        return Err(Reason::InvalidSchema.into());
                    };
                    positive |= claim.value_cbor() == b"\xf5" && threshold >= *query;
                    below |= claim.value_cbor() == b"\xf4" && threshold <= *query;
                }
                let direct = alternative
                    && index == 0
                    && first
                        .disclosures()
                        .any(|field| field.namespace() == NS && field.identifier() == "height");
                if direct {
                    positive = false;
                    below = false;
                }
                uncovered |= !positive && !below && !direct;
                negative |= below;
                let row = actual
                    .outcome()
                    .associations
                    .get(index)
                    .ok_or(Reason::BytePreservation)?;
                if row.uncovered_element_count != u32::from(!positive && !below && !direct)
                    || row.age_not_established_count != u32::from(below)
                    || row.positive_age_target_count != u32::from(positive)
                {
                    return Err(Reason::BytePreservation.into());
                }
            }
            let expected = if uncovered {
                Disposition::Uncovered
            } else if negative && flags & 2 != 0 {
                Disposition::AgeNotEstablished
            } else {
                Disposition::Accepted
            };
            if actual.outcome().disposition.as_known() != Some(expected)
                || actual.accepted().is_some() != (expected == Disposition::Accepted)
                || actual.outcome().unique_document_count != 1
                || actual.outcome().associations.len() != count
                || !core::ptr::eq(actual.authentication(), &authentication)
            {
                return Err(Reason::BytePreservation.into());
            }
            Ok(expected == Disposition::Accepted)
        },
    );
    match result {
        Ok(result) => result,
        Err(_) => Ok(false),
    }
}
