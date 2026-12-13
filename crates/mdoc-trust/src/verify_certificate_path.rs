// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    IssuerCertificateScope, IssuerTrustError, IssuerTrustErrorReason, SsiIssuerTrustContext,
};
use ssi_revocation::{StatusCheckError, StatusChecker};
use ssi_trust::{
    SignatureVerifier, TrustAnchorKind, TrustConfig, TrustFailureReason, TrustOutcome,
    evaluate_trust_decision,
};
use ssi_x509::{MAX_X509_CHAIN_CERTIFICATES, X509Certificate, parse_cert_der};

use zeroize::Zeroizing;

const MIN_CERTIFICATE_PATH_CERTIFICATES: usize = 2;
struct CurrentStatus<'a> {
    checker: &'a dyn StatusChecker,
    now: u64,
}
impl StatusChecker for CurrentStatus<'_> {
    fn check(
        &self,
        certificate: &X509Certificate,
        _path_time: u64,
    ) -> Result<(), StatusCheckError> {
        // The DS path uses signed time, whereas its revocation evidence must
        // describe the trusted presentation snapshot. SSI owns status signature,
        // freshness and authoritative-source checks; this adapter changes time only.
        self.checker.check(certificate, self.now)
    }
}

pub(crate) fn resolve_selected_path(
    presented: &[Vec<u8>],
    configuration: TrustConfig,
    unverified_signed: u64,
    now: u64,
    scope: IssuerCertificateScope,
    signatures: &dyn SignatureVerifier,
    status: &dyn StatusChecker,
) -> Result<SsiIssuerTrustContext, IssuerTrustError> {
    crate::evaluate_issuer_policy::check_configuration(
        &configuration,
        unverified_signed,
        now,
        scope,
    )?;
    if presented.is_empty() || presented.len() > MAX_X509_CHAIN_CERTIFICATES {
        return Err(IssuerTrustErrorReason::CertificateRejected.into());
    }
    let mut certificates = Zeroizing::new(Vec::new());
    certificates
        .try_reserve_exact(presented.len())
        .map_err(|_| IssuerTrustErrorReason::AllocationFailed)?;
    for bytes in presented {
        // 2021 B.1.1 / DIS B.1.1 exclude IACA from issuerAuth x5chain.
        // The list-signer scope can carry an already configured trust point,
        // selected from the authenticated MSO under DIS 12.3.6.2. It never
        // promotes received material to an additional configured root.
        if scope != IssuerCertificateScope::MsoRevocationListSigner
            && configuration
                .trust_roots
                .iter()
                .any(|root| crypto_constant_time::ct_eq(bytes, &root.der))
        {
            return Err(IssuerTrustErrorReason::PresentedTrustAnchor.into());
        }
        certificates
            .push(parse_cert_der(bytes).map_err(|_| IssuerTrustErrorReason::CertificateRejected)?);
    }
    let decision = evaluate_trust_decision(
        &certificates,
        &configuration,
        signatures,
        Some(&CurrentStatus {
            checker: status,
            now,
        }),
    )
    .map_err(|_| IssuerTrustErrorReason::EvaluationFailed)?;
    match decision.outcome() {
        TrustOutcome::Trusted => {}
        TrustOutcome::Rejected => {
            let reason = if decision
                .failures()
                .contains(&TrustFailureReason::StatusRevoked)
            {
                IssuerTrustErrorReason::Revoked
            } else if decision
                .failures()
                .contains(&TrustFailureReason::StatusSuspended)
            {
                IssuerTrustErrorReason::Suspended
            } else {
                IssuerTrustErrorReason::PathRejected
            };
            return Err(reason.into());
        }
        _ => return Err(IssuerTrustErrorReason::PathIndeterminate.into()),
    }
    let chain = decision
        .chain()
        .ok_or(IssuerTrustErrorReason::PathContextMismatch)?;
    let leaf = chain
        .certs
        .first()
        .ok_or(IssuerTrustErrorReason::PathContextMismatch)?;
    let anchor = chain
        .certs
        .last()
        .ok_or(IssuerTrustErrorReason::PathContextMismatch)?;
    let evidence = decision.evidence();
    let selected = evidence
        .trust_anchor
        .ok_or(IssuerTrustErrorReason::PathContextMismatch)?;
    let root = configuration
        .trust_roots
        .get(usize::from(selected.configured_index))
        .ok_or(IssuerTrustErrorReason::PathContextMismatch)?;
    if chain.certs.len() < MIN_CERTIFICATE_PATH_CERTIFICATES
        || selected.kind != TrustAnchorKind::RootCertificate
        || !crypto_constant_time::ct_eq(
            &leaf.der,
            presented
                .first()
                .ok_or(IssuerTrustErrorReason::CertificateRejected)?,
        )
        || !crypto_constant_time::ct_eq(&anchor.der, &root.der)
        || evidence.evaluated_at != configuration.now
        || evidence.purpose != configuration.evaluation.purpose
        || evidence.policy_id != configuration.evaluation.policy_id
        || evidence.source != configuration.evaluation.source
    {
        return Err(IssuerTrustErrorReason::PathContextMismatch.into());
    }
    let anchor_start = timestamp(anchor.not_before.unix_timestamp())?;
    let anchor_end = timestamp(anchor.not_after.unix_timestamp())?;
    if now < anchor_start || now > anchor_end {
        return Err(IssuerTrustErrorReason::AnchorNotCurrent.into());
    }
    if scope == IssuerCertificateScope::MobileDrivingLicence {
        crate::evaluate_issuer_policy::check_mdl_linkage(chain)?;
    }

    Ok(SsiIssuerTrustContext {
        configuration,
        decision,
        scope,
        evaluated_at: now,
        received_certificates: certificates,
    })
}

pub(crate) fn timestamp(value: i64) -> Result<u64, IssuerTrustError> {
    u64::try_from(value).map_err(|_| IssuerTrustErrorReason::InvalidTime.into())
}
