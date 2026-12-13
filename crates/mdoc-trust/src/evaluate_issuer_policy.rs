// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{IssuerTrustError, IssuerTrustErrorReason};
use ssi_trust::{StatusRequirement, TrustConfig};
use ssi_x509::policy::TrustAnchorRequirement;
use ssi_x509::{
    DistinguishedName, ExtendedKeyUsagePurpose, NameAttributeKind, NameAttributeValue, X509Chain,
};
use time::OffsetDateTime;

pub(crate) const MDL_DOCUMENT_SIGNER_PURPOSE: &str = "1.0.18013.5.1.2";
const ISO_COUNTRY_BYTES: usize = 2;

/// Explicit document scope for additional issuer-certificate interpretation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuerCertificateScope {
    /// Deployment supplies the document's explicit certificate-purpose/profile policy.
    GenericMdoc,
    /// DIS 12.3.6 list signer. Its EKU is optional; the caller checks
    /// any present purpose against explicitly provisioned status-signing OIDs.
    MsoRevocationListSigner,
    /// Enforce ISO mDL DS purpose and IACA/leaf country and state linkage.
    /// This bounded linkage check does not establish complete Annex B conformance.
    MobileDrivingLicence,
}

pub(crate) fn check_configuration(
    cfg: &TrustConfig,
    signed: u64,
    now: u64,
    scope: IssuerCertificateScope,
) -> Result<(), IssuerTrustError> {
    evaluation_time(now)?;
    if signed > now {
        return Err(IssuerTrustErrorReason::InvalidTime.into());
    }
    if u64::try_from(cfg.now.unix_timestamp()).ok() != Some(signed) || cfg.now.nanosecond() != 0 {
        return Err(IssuerTrustErrorReason::SigningTimeMismatch.into());
    }
    check_policy(cfg, scope)
}

pub(crate) fn evaluation_time(seconds: u64) -> Result<OffsetDateTime, IssuerTrustError> {
    let seconds = i64::try_from(seconds).map_err(|_| IssuerTrustErrorReason::InvalidTime)?;
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| IssuerTrustErrorReason::InvalidTime.into())
}

pub(crate) fn check_policy(
    cfg: &TrustConfig,
    scope: IssuerCertificateScope,
) -> Result<(), IssuerTrustError> {
    let policy = &cfg.policy;
    if cfg.trust_roots.is_empty()
        || !cfg.direct_trust.is_empty()
        || !policy.require_v3
        || !policy.reject_unknown_critical_extensions
        || !policy.require_leaf_not_ca
        || !policy.require_intermediate_ca
        || !policy.require_leaf_digital_signature
        || policy.trust_anchor_requirement != TrustAnchorRequirement::Rfc5280Ca
        || (scope != IssuerCertificateScope::MsoRevocationListSigner
            && policy.required_leaf_eku_any_of.is_empty())
        || cfg.evaluation.status_policy.leaf != StatusRequirement::Required
        || cfg.evaluation.status_policy.intermediates != StatusRequirement::Required
    {
        return Err(IssuerTrustErrorReason::ConfigurationRejected.into());
    }
    if scope == IssuerCertificateScope::MobileDrivingLicence {
        // 2021 B.1.4 / DIS B.1.4 select the DS purpose, not a TLS
        // purpose that happens to chain to the same root. An any-of list with
        // another purpose could otherwise admit a different certificate role.
        let [ExtendedKeyUsagePurpose::Other(oid)] = policy.required_leaf_eku_any_of.as_slice()
        else {
            return Err(IssuerTrustErrorReason::MdlPolicyRejected.into());
        };
        if oid.as_str() != MDL_DOCUMENT_SIGNER_PURPOSE {
            return Err(IssuerTrustErrorReason::MdlPolicyRejected.into());
        }
    }
    Ok(())
}
pub(crate) fn check_mdl_linkage(chain: &X509Chain) -> Result<(), IssuerTrustError> {
    let leaf = chain
        .certs
        .first()
        .ok_or(IssuerTrustErrorReason::PathContextMismatch)?;
    let root = chain
        .certs
        .last()
        .ok_or(IssuerTrustErrorReason::PathContextMismatch)?;
    let leaf_country = attribute(&leaf.profile.subject, NameAttributeKind::CountryName)?
        .ok_or(IssuerTrustErrorReason::MdlPolicyRejected)?;
    let root_country = attribute(&root.profile.subject, NameAttributeKind::CountryName)?
        .ok_or(IssuerTrustErrorReason::MdlPolicyRejected)?;
    if leaf_country.len() != ISO_COUNTRY_BYTES
        || !leaf_country.bytes().all(|b| b.is_ascii_uppercase())
        || leaf_country != root_country
    {
        return Err(IssuerTrustErrorReason::MdlPolicyRejected.into());
    }
    // 2021 9.3.3 / DIS 12.8.3 require matching country/state. B.1.4 also
    // requires a leaf state when the IACA contains one; do not turn absence
    // into a wildcard or infer jurisdiction from disclosed wallet attributes.
    let leaf_state = attribute(
        &leaf.profile.subject,
        NameAttributeKind::StateOrProvinceName,
    )?;
    if let Some(root_state) = attribute(
        &root.profile.subject,
        NameAttributeKind::StateOrProvinceName,
    )? && leaf_state != Some(root_state)
    {
        return Err(IssuerTrustErrorReason::MdlPolicyRejected.into());
    }
    Ok(())
}
pub(crate) fn attribute(
    name: &DistinguishedName,
    kind: NameAttributeKind,
) -> Result<Option<&str>, IssuerTrustError> {
    let mut found = None;
    for rdn in &name.rdns {
        for attribute in &rdn.attributes {
            if attribute.kind == kind {
                let NameAttributeValue::Text(value) = &attribute.value else {
                    return Err(IssuerTrustErrorReason::MdlPolicyRejected.into());
                };
                if found.is_some() || value.is_empty() {
                    return Err(IssuerTrustErrorReason::MdlPolicyRejected.into());
                }
                found = Some(value.as_str());
            }
        }
    }
    Ok(found)
}
