// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::evaluate_issuer_policy::{MDL_DOCUMENT_SIGNER_PURPOSE, check_policy, evaluation_time};
use crate::{IssuerCertificateScope, IssuerTrustError, IssuerTrustErrorReason as Reason};
use ssi_revocation::{
    CompositeRevocationPolicy, CompositeStatusChecker, OcspPolicy, OcspStatusChecker, SoftFailMode,
    StatusChecker,
};
use ssi_trust::{
    CertificateStatusPolicy, MAX_TRUST_ROOTS, StatusRequirement, TrustConfig,
    TrustEvaluationContext, TrustSourceEvidence,
};
use ssi_x509::policy::{TrustAnchorRequirement, X509Policy};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier, parse_cert_der};
use time::OffsetDateTime;

/// Verified-status service inputs selected by the deployment.
/// Each provider authenticates its evidence, binds it to the certificate, and
/// checks freshness at the supplied evaluation time. The reader supplies time
/// and policy through SSI and never fetches a certificate-supplied URL.
pub struct IssuerStatusSources<'a> {
    /// Optional SSI OCSP backend enforcing the supplied policy per check.
    pub ocsp: Option<&'a dyn OcspStatusChecker>,
    /// Optional SSI CRL backend. It must enforce signer and freshness checks.
    pub crl: Option<&'a dyn StatusChecker>,
    /// Local freshness requirements applied if an OCSP source is enabled.
    pub ocsp_policy: OcspPolicy,
    /// Strict or fallback only for unavailable evidence.
    pub soft_fail: SoftFailMode,
}

/// Owned issuer configuration and authoritative status inputs for one reader evaluation.
/// Root selection and trust-source authentication belong to the deployment.
pub struct IssuerTrustProvision<'a> {
    configuration: TrustConfig,
    scope: IssuerCertificateScope,
    status: IssuerStatusSources<'a>,
}

impl<'a> IssuerTrustProvision<'a> {
    /// Adopt an explicit SSI policy. Its path time is set during verification.
    /// # Errors
    /// Returns a fixed policy reason if a required anchor, purpose or status
    /// constraint is absent, or if the status fallback or freshness is too weak.
    pub fn new(
        configuration: TrustConfig,
        scope: IssuerCertificateScope,
        status: IssuerStatusSources<'a>,
    ) -> Result<Self, IssuerTrustError> {
        if configuration.trust_roots.len() > MAX_TRUST_ROOTS {
            return Err(Reason::ConfigurationRejected.into());
        }
        check_policy(&configuration, scope)?;
        if (status.ocsp.is_none() && status.crl.is_none())
            || !matches!(
                status.soft_fail,
                SoftFailMode::Strict | SoftFailMode::FallbackOnUnavailable
            )
            || (status.ocsp.is_some()
                && !status.ocsp_policy.require_next_update
                && status.ocsp_policy.max_age_secs.is_none())
        {
            return Err(Reason::StatusPolicyRejected.into());
        }
        Ok(Self {
            configuration,
            scope,
            status,
        })
    }

    /// Configure the strict mDL issuer path from deployment-approved IACA DER
    /// and its trust-source record. SSI owns the bounded DER parser and path checks.
    /// # Errors
    /// Returns fixed configuration, certificate or allocation reasons.
    pub fn mdl_from_iaca_der(
        anchors: &[&[u8]],
        source: TrustSourceEvidence,
        status: IssuerStatusSources<'a>,
    ) -> Result<Self, IssuerTrustError> {
        if anchors.is_empty() || anchors.len() > MAX_TRUST_ROOTS {
            return Err(Reason::ConfigurationRejected.into());
        }
        let mut roots = Vec::new();
        roots
            .try_reserve_exact(anchors.len())
            .map_err(|_| Reason::AllocationFailed)?;
        for anchor in anchors {
            roots.push(parse_cert_der(anchor).map_err(|_| Reason::CertificateRejected)?);
        }
        let usage =
            ObjectIdentifier::parse(MDL_DOCUMENT_SIGNER_PURPOSE).ok_or(Reason::ProviderContract)?;
        let mut purposes = Vec::new();
        purposes
            .try_reserve_exact(1)
            .map_err(|_| Reason::AllocationFailed)?;
        purposes.push(ExtendedKeyUsagePurpose::Other(usage));
        Self::new(
            TrustConfig {
                trust_roots: roots,
                now: OffsetDateTime::UNIX_EPOCH,
                policy: X509Policy {
                    require_leaf_digital_signature: true,
                    // Table B.3 in both 2021 and the edition-2 DIS
                    // requires a positive, nonzero signer serial. Select SSI's
                    // policy here; parsing alone permits legacy zero serials.
                    require_positive_leaf_serial: true,
                    required_leaf_eku_any_of: purposes,
                    trust_anchor_requirement: TrustAnchorRequirement::Rfc5280Ca,
                    ..X509Policy::default()
                },
                link_policy: Default::default(),
                evaluation: TrustEvaluationContext {
                    source: Some(source),
                    status_policy: CertificateStatusPolicy {
                        leaf: StatusRequirement::Required,
                        intermediates: StatusRequirement::Required,
                        trust_anchor: StatusRequirement::Exempt,
                    },
                    ..TrustEvaluationContext::default()
                },
                direct_trust: Vec::new(),
            },
            IssuerCertificateScope::MobileDrivingLicence,
            status,
        )
    }

    /// Bind the existing SSI composite status checker to this presentation instant.
    /// The owned configuration is available for the candidate issuer signing time.
    /// # Errors
    /// Returns an invalid-time reason if the instant is zero or out of range.
    pub fn with_presentation<R>(
        self,
        now: u64,
        use_policy: impl FnOnce(
            IssuerCertificateScope,
            &dyn StatusChecker,
            IssuerPathConfiguration,
        ) -> R,
    ) -> Result<R, IssuerTrustError> {
        if now == 0 {
            return Err(Reason::InvalidTime.into());
        }
        evaluation_time(now)?;
        let checker = CompositeStatusChecker {
            policy: CompositeRevocationPolicy {
                prefer_ocsp: self.status.ocsp.is_some(),
                prefer_crl: self.status.crl.is_some(),
                prefer_statuslist: false,
                soft_fail: self.status.soft_fail,
                now_unix: now,
                ocsp: self.status.ocsp_policy,
            },
            ocsp: self.status.ocsp,
            crl: self.status.crl,
        };
        Ok(use_policy(
            self.scope,
            &checker,
            IssuerPathConfiguration {
                configuration: self.configuration,
                presentation_time: now,
            },
        ))
    }
}

/// One-use issuer path configuration matched to the same presentation snapshot.
pub struct IssuerPathConfiguration {
    configuration: TrustConfig,
    presentation_time: u64,
}

impl IssuerPathConfiguration {
    /// Set the evaluation instant to the candidate MSO's signed timestamp.
    /// Successful issuerAuth is needed to authenticate this candidate.
    /// # Errors
    /// Returns invalid time if the candidate is out of range or in the future.
    pub fn at_signing_time(mut self, signed: u64) -> Result<TrustConfig, IssuerTrustError> {
        if signed > self.presentation_time {
            return Err(Reason::InvalidTime.into());
        }
        self.configuration.now = evaluation_time(signed)?;
        Ok(self.configuration)
    }
}
