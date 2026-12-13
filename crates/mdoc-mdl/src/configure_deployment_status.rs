// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DeploymentError, DeploymentErrorReason as Reason};
use mdoc_trust::IssuerStatusSources;
use ssi_revocation::{
    CompositeRevocationPolicy, CompositeStatusChecker, SoftFailMode, StatusCheckError,
    StatusChecker,
};
use ssi_x509::X509Certificate;

/// Existing SSI OCSP/CRL composition constructed at each actual evaluation instant.
/// The same capability can be installed before a mobile exchange captures its
/// receive time. No construction-time clock can replace that later instant.
pub struct SsiDeploymentCertificateStatus<'a> {
    sources: IssuerStatusSources<'a>,
}
impl<'a> SsiDeploymentCertificateStatus<'a> {
    /// Configure authoritative certificate-status services and explicit fallback.
    /// # Errors
    /// Reject missing services, unbounded OCSP freshness or unsafe fallback modes.
    pub fn new(sources: IssuerStatusSources<'a>) -> Result<Self, DeploymentError> {
        if (sources.ocsp.is_none() && sources.crl.is_none())
            || !matches!(
                sources.soft_fail,
                SoftFailMode::Strict | SoftFailMode::FallbackOnUnavailable
            )
            || (sources.ocsp.is_some()
                && !sources.ocsp_policy.require_next_update
                && sources.ocsp_policy.max_age_secs.is_none())
        {
            return Err(Reason::Configuration.into());
        }
        Ok(Self { sources })
    }
}
impl StatusChecker for SsiDeploymentCertificateStatus<'_> {
    fn check(&self, certificate: &X509Certificate, now: u64) -> Result<(), StatusCheckError> {
        CompositeStatusChecker {
            policy: CompositeRevocationPolicy {
                prefer_ocsp: self.sources.ocsp.is_some(),
                prefer_crl: self.sources.crl.is_some(),
                prefer_statuslist: false,
                soft_fail: self.sources.soft_fail,
                now_unix: now,
                ocsp: self.sources.ocsp_policy,
            },
            ocsp: self.sources.ocsp,
            crl: self.sources.crl,
        }
        .check(certificate, now)
    }
}
