// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_deployment::{
    DIGEST_BYTES, MAX_DEPLOYMENT_BYTES, MAX_DEPLOYMENT_RECORDS, MAX_JURISDICTION_BYTES,
    MAX_QUALIFICATIONS, MAX_STATUS_EKU_COUNT, MAX_STATUS_OID_BYTES, MAX_STATUS_URI_BYTES,
};
use crate::{DeploymentError, DeploymentErrorReason as Reason, ProfileKind};
use buffa::Message;
use rmdoc_proto::v1::{
    DeploymentAdministrativePolicy as AdministrativePolicy,
    DeploymentConstraintAssessment as Assessment, DeploymentCredentialState as State,
    DeploymentDrivingRuleKind as Rule, DeploymentEuropeanAttestation as Attestation,
    DeploymentEuropeanRecognition as Recognition, DeploymentProfile as Profile,
    DeploymentStatusMechanism as Mechanism, DeploymentStatusSignature as Signature,
    DeploymentTrustSnapshot,
};
use ssi_trust::TrustSourceEvidence;

pub(crate) fn profile(value: ProfileKind) -> Profile {
    match value {
        ProfileKind::Iso2021 => Profile::Iso2021,
        ProfileKind::Edition2Draft => Profile::Edition2Draft,
        ProfileKind::Aamva1_6 => Profile::Aamva16,
        ProfileKind::UsRealId => Profile::UsRealId,
        ProfileKind::UsRealIdFederalWaiver => Profile::UsRealIdFederalWaiver,
        ProfileKind::European2026 => Profile::European2026,
    }
}
pub(crate) fn current(
    start: u64,
    observed: u64,
    end: u64,
    now: u64,
) -> Result<(), DeploymentError> {
    if now < start || observed > now || now >= end {
        return Err(Reason::Freshness.into());
    }
    Ok(())
}
fn ordered(start: u64, observed: u64, end: u64) -> bool {
    start < end && observed < end
}
fn digest(bytes: &[u8]) -> bool {
    bytes.len() == DIGEST_BYTES
}
fn identifier(bytes: &[u8]) -> bool {
    // Only opaque control-plane IDs reserve zero as an unset sentinel. A hash
    // has the complete SHA-256 output domain, including an all-zero value.
    digest(bytes) && bytes.iter().any(|byte| *byte != 0)
}
pub(crate) fn validate(
    value: &DeploymentTrustSnapshot,
    source: TrustSourceEvidence,
) -> Result<(), DeploymentError> {
    if value.source_id.as_ref() != source.source_id
        || value.snapshot_id.as_ref() != source.snapshot_id
        || !identifier(&source.source_id)
        || !identifier(&source.snapshot_id)
    {
        return Err(Reason::Source.into());
    }
    if !matches!(
        value.administrative_policy.as_known(),
        Some(
            AdministrativePolicy::RequireCurrentRecord | AdministrativePolicy::AllowProfileUnknown
        )
    ) || !ordered(value.not_before, value.observed_at, value.valid_until)
        || value.status_max_age_seconds == 0
    {
        return Err(Reason::Configuration.into());
    }
    if value.issuers.is_empty()
        || value.issuers.len() > MAX_QUALIFICATIONS
        || value.administrative_status.len() > MAX_DEPLOYMENT_RECORDS
        || value.status_endpoints.len() > MAX_DEPLOYMENT_RECORDS
        || value.driving_decisions.len() > MAX_DEPLOYMENT_RECORDS
    {
        return Err(Reason::Resource.into());
    }
    for id in [
        value.administrative_source_id.as_ref(),
        value.jurisdiction_source_id.as_ref(),
    ] {
        if !id.is_empty() && !identifier(id) {
            return Err(Reason::Source.into());
        }
    }
    // Generated Buffa sizing is the authoritative serialized-size calculation.
    // Typed callers receive the same byte ceiling as binary provisioning.
    let encoded_size = usize::try_from(value.try_encoded_len().map_err(|_| Reason::Resource)?)
        .map_err(|_| Reason::Resource)?;
    if encoded_size > MAX_DEPLOYMENT_BYTES {
        return Err(Reason::Resource.into());
    }
    for (index, item) in value.issuers.iter().enumerate() {
        let kind = item.profile.as_known().ok_or(Reason::Configuration)?;
        if !ordered(item.not_before, item.observed_at, item.valid_until)
            || kind == Profile::Unspecified
            || item.country.len() != 2
            || !item
                .country
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_uppercase())
            || item.jurisdiction.len() > MAX_JURISDICTION_BYTES
            || item.iaca_certificate_der.is_empty()
            || item.iaca_certificate_der.len() > ssi_x509::MAX_X509_CERTIFICATE_DER_BYTES
        {
            return Err(Reason::Configuration.into());
        }
        if kind == Profile::European2026 {
            if !matches!(
                item.european_attestation.as_known(),
                Some(Attestation::Qualified | Attestation::PublicSectorAuthenticSource)
            ) || !matches!(
                item.european_recognition.as_known(),
                Some(Recognition::NationalAcceptance | Recognition::ApplicableMutualRecognition)
            ) {
                return Err(Reason::Configuration.into());
            }
        } else if item.european_attestation.as_known() != Some(Attestation::Unspecified)
            || item.european_recognition.as_known() != Some(Recognition::Unspecified)
        {
            return Err(Reason::Configuration.into());
        }
        if value.issuers[..index].iter().any(|old| {
            old.profile == item.profile && old.iaca_certificate_der == item.iaca_certificate_der
        }) {
            return Err(Reason::Qualification.into());
        }
    }
    for (index, item) in value.administrative_status.iter().enumerate() {
        if !digest(item.issuer_certificate_sha256.as_ref())
            || !digest(item.iaca_certificate_sha256.as_ref())
            || !digest(item.issuer_auth_payload_sha256.as_ref())
            || !ordered(value.not_before, item.observed_at, item.valid_until)
            || !matches!(
                item.state.as_known(),
                Some(State::Active | State::Revoked | State::Suspended | State::Unknown)
            )
            || value.administrative_status[..index].iter().any(|old| {
                old.issuer_auth_payload_sha256 == item.issuer_auth_payload_sha256
                    && old.issuer_certificate_sha256 == item.issuer_certificate_sha256
                    && old.iaca_certificate_sha256 == item.iaca_certificate_sha256
            })
        {
            return Err(Reason::Configuration.into());
        }
    }
    for (index, item) in value.status_endpoints.iter().enumerate() {
        if item.uri.len() > MAX_STATUS_URI_BYTES
            || !item.uri.as_str().starts_with("https://")
            || ssi_x509::validate_certificate_general_name_uri(item.uri.as_str()).is_err()
            || !matches!(
                item.mechanism.as_known(),
                Some(Mechanism::IdentifierList | Mechanism::IndexedList)
            )
            || !matches!(
                item.signature.as_known(),
                Some(Signature::Es256P256 | Signature::Es384P384 | Signature::Es512P521)
            )
            || item.allowed_extended_key_usage_oids.len() > MAX_STATUS_EKU_COUNT
            || value.status_endpoints[..index]
                .iter()
                .any(|old| old.uri == item.uri && old.mechanism == item.mechanism)
        {
            return Err(Reason::Configuration.into());
        }
        for oid in &item.allowed_extended_key_usage_oids {
            if oid.len() > MAX_STATUS_OID_BYTES
                || ssi_x509::ObjectIdentifier::parse(oid.as_str()).is_none()
            {
                return Err(Reason::Configuration.into());
            }
        }
    }
    for (index, item) in value.driving_decisions.iter().enumerate() {
        let kind = item.kind.as_known().ok_or(Reason::Configuration)?;
        let condition_required = matches!(
            kind,
            Rule::IsoCode
                | Rule::DomesticRestriction
                | Rule::DomesticEndorsement
                | Rule::EuropeanCode
        );
        if !digest(item.disclosed_document_sha256.as_ref())
            || !digest(item.issuer_certificate_sha256.as_ref())
            || !digest(item.iaca_certificate_sha256.as_ref())
            || !identifier(item.transaction_id.as_ref())
            || !digest(item.issuer_auth_payload_sha256.as_ref())
            || !digest(item.privilege_sha256.as_ref())
            || item.jurisdiction.is_empty()
            || item.jurisdiction.len() > MAX_JURISDICTION_BYTES
            || item
                .profile
                .as_known()
                .is_none_or(|p| p == Profile::Unspecified)
            || kind == Rule::Unspecified
            || !matches!(
                item.assessment.as_known(),
                Some(Assessment::Satisfied | Assessment::Denied | Assessment::Unassessed)
            )
            || !ordered(value.not_before, item.observed_at, item.valid_until)
            || (condition_required && !digest(item.condition_sha256.as_ref()))
            || (!condition_required && !item.condition_sha256.is_empty())
        {
            return Err(Reason::Configuration.into());
        }
        if value.driving_decisions[..index].iter().any(|old| {
            old.transaction_id == item.transaction_id
                && old.disclosed_document_sha256 == item.disclosed_document_sha256
                && old.issuer_certificate_sha256 == item.issuer_certificate_sha256
                && old.iaca_certificate_sha256 == item.iaca_certificate_sha256
                && old.issuer_auth_payload_sha256 == item.issuer_auth_payload_sha256
                && old.jurisdiction == item.jurisdiction
                && old.profile == item.profile
                && old.kind == item.kind
                && old.privilege_sha256 == item.privilege_sha256
                && old.condition_sha256 == item.condition_sha256
        }) {
            return Err(Reason::Configuration.into());
        }
    }
    Ok(())
}
