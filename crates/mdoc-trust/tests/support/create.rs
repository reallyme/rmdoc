// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "synthetic certificate helpers serve separate integration binaries"
)]
use mdoc_trust::{IssuerTrustError, IssuerTrustErrorReason};
use ssi_revocation::{StatusCheckError, StatusChecker};
use ssi_trust::{
    CertificateStatusPolicy, ChainLinkPolicy, StatusRequirement, TrustConfig,
    TrustEvaluationContext,
};
use ssi_x509::policy::{TrustAnchorRequirement, X509Policy};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier, X509Certificate, parse_cert_der};
use std::cell::Cell;
use thiserror::Error;

pub const SIGNED: u64 = 1_700_000_000;
pub const NOW: u64 = 1_700_000_200;
pub const ROOT: &[u8] = include_bytes!("../../../../vectors/issuer-trust/root.der");
pub const PROFILE_ROOT: &[u8] = include_bytes!("../../../../vectors/issuer-trust/profile-root.der");
pub const LEAF: &[u8] = include_bytes!("../../../../vectors/issuer-trust/leaf.der");
#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic trust operation failed")]
    Trust(#[from] IssuerTrustError),
    #[error("synthetic shared certificate operation failed")]
    Certificate(#[from] ssi_x509::X509Error),
    #[error("synthetic certificate fixture invalid")]
    Fixture,
}
pub fn configuration(root: &[u8], signed: u64) -> Result<TrustConfig, TestError> {
    let now = time::OffsetDateTime::from_unix_timestamp(
        i64::try_from(signed).map_err(|_| TestError::Fixture)?,
    )
    .map_err(|_| TestError::Fixture)?;
    Ok(TrustConfig {
        trust_roots: vec![parse_cert_der(root)?],
        now,
        policy: X509Policy {
            require_leaf_digital_signature: true,
            required_leaf_eku_any_of: vec![ExtendedKeyUsagePurpose::Other(
                ObjectIdentifier::parse("1.0.18013.5.1.2").ok_or(TestError::Fixture)?,
            )],
            trust_anchor_requirement: TrustAnchorRequirement::Rfc5280Ca,
            ..X509Policy::default()
        },
        link_policy: ChainLinkPolicy::default(),
        evaluation: TrustEvaluationContext {
            status_policy: CertificateStatusPolicy {
                leaf: StatusRequirement::Required,
                intermediates: StatusRequirement::Required,
                trust_anchor: StatusRequirement::Exempt,
            },
            ..TrustEvaluationContext::default()
        },
        direct_trust: Vec::new(),
    })
}
pub fn configured(signed: u64) -> Result<TrustConfig, IssuerTrustError> {
    configuration(ROOT, signed).map_err(|_| IssuerTrustErrorReason::ProviderContract.into())
}

pub fn profiled(signed: u64) -> Result<TrustConfig, IssuerTrustError> {
    let mut config = configuration(PROFILE_ROOT, signed)
        .map_err(|_| IssuerTrustErrorReason::ProviderContract)?;
    config.policy.require_positive_leaf_serial = true;
    Ok(config)
}
pub struct Status {
    pub calls: Cell<u32>,
    pub seen_time: Cell<u64>,
    pub reason: Option<StatusCheckError>,
}
impl Status {
    pub const fn new(reason: Option<StatusCheckError>) -> Self {
        Self {
            calls: Cell::new(0),
            seen_time: Cell::new(0),
            reason,
        }
    }
}
impl StatusChecker for Status {
    fn check(&self, _certificate: &X509Certificate, now: u64) -> Result<(), StatusCheckError> {
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(StatusCheckError::Unavailable)?,
        );
        self.seen_time.set(now);
        self.reason.map_or(Ok(()), Err)
    }
}
