// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_trust::{
    IssuerCertificateScope, IssuerStatusSources, IssuerTrustErrorReason, IssuerTrustProvision,
    SsiCertificateSignatures, resolve_ssi_issuer_path,
};
use ssi_revocation::{OcspPolicy, SoftFailMode, StatusCheckError, StatusChecker};
use ssi_trust::{
    CertificateStatusPolicy, ChainLinkPolicy, StatusRequirement, TrustConfig,
    TrustEvaluationContext, TrustOutcome, TrustSourceEvidence,
};
use ssi_x509::policy::{TrustAnchorRequirement, X509Policy};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier, X509Certificate, parse_cert_der};
use std::cell::Cell;
use zeroize::Zeroizing;
const SIGNED: u64 = 1_700_000_000;
const ROOT: &[u8] = include_bytes!("../seeds/issuer_trust/root-der");
pub(crate) struct Status {
    pub(crate) reason: Option<StatusCheckError>,
    pub(crate) calls: Cell<u32>,
    pub(crate) time: Cell<u64>,
}
impl StatusChecker for Status {
    fn check(&self, _certificate: &X509Certificate, now: u64) -> Result<(), StatusCheckError> {
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(StatusCheckError::Unavailable)?,
        );
        self.time.set(now);
        self.reason.map_or(Ok(()), Err)
    }
}
pub(crate) fn configuration() -> Result<TrustConfig, InvariantError> {
    Ok(TrustConfig {
        trust_roots: vec![parse_cert_der(ROOT).map_err(|_| InvariantReason::InvalidSchema)?],
        now: time::OffsetDateTime::from_unix_timestamp(1_700_000_000)
            .map_err(|_| InvariantReason::InvalidSchema)?,
        policy: X509Policy {
            require_leaf_digital_signature: true,
            required_leaf_eku_any_of: vec![ExtendedKeyUsagePurpose::Other(
                ObjectIdentifier::parse("1.0.18013.5.1.2").ok_or(InvariantReason::InvalidSchema)?,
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
/// Exercise raw synthetic certificate input and explicit time/status/policy selectors.
/// Four selector bytes followed by DER are test framing, not ISO wire encoding.
/// # Errors
/// Returns only fixed path/status/time, context-binding or protected-owner invariants.
pub fn exercise_issuer_trust(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() < 4 || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let scope = if input.first().copied().unwrap_or(0) & 1 == 0 {
        IssuerCertificateScope::GenericMdoc
    } else {
        IssuerCertificateScope::MobileDrivingLicence
    };
    let status = input.get(1).copied().unwrap_or(0) % 7;
    let now = match input.get(2).copied().unwrap_or(0) % 4 {
        0 => 1_700_000_200,
        1 => 1_699_999_999,
        2 => 1_700_000_050,
        _ => u64::MAX,
    };
    let policy = input.get(3).copied().unwrap_or(0) % 4;
    let bytes = input.get(4..).ok_or(InvariantReason::InvalidSchema)?;
    let mut cfg = configuration()?;
    match policy {
        1 => cfg.policy.require_v3 = false,
        2 => cfg.evaluation.status_policy.leaf = StatusRequirement::Optional,
        3 => cfg.now += time::Duration::SECOND,
        _ => {}
    }
    let checker = Status {
        reason: match status {
            0 => None,
            1 => Some(StatusCheckError::Revoked),
            2 => Some(StatusCheckError::Unavailable),
            3 => Some(StatusCheckError::Expired),
            4 => Some(StatusCheckError::Unknown),
            5 => Some(StatusCheckError::InvalidSignature),
            _ => Some(StatusCheckError::Suspended),
        },
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let result = resolve_ssi_issuer_path(
        &[bytes.to_vec()],
        cfg,
        SIGNED,
        now,
        scope,
        &SsiCertificateSignatures,
        &checker,
    );
    if now < SIGNED || now == u64::MAX {
        if result.err().map(|e| e.reason()) != Some(IssuerTrustErrorReason::InvalidTime)
            || checker.calls.get() != 0
        {
            return Err(InvariantReason::RejectionReason.into());
        }
        return Ok(());
    }
    if policy != 0 {
        let expected = if policy == 3 {
            IssuerTrustErrorReason::SigningTimeMismatch
        } else {
            IssuerTrustErrorReason::ConfigurationRejected
        };
        if result.err().map(|e| e.reason()) != Some(expected) || checker.calls.get() != 0 {
            return Err(InvariantReason::RejectionReason.into());
        }
        return Ok(());
    }
    if checker.calls.get() > 0 && checker.time.get() != now {
        return Err(InvariantReason::VersionBoundary.into());
    }
    exercise_mdl_provision(bytes, checker.reason, now)?;
    if let Ok(resolved) = result {
        if status != 0
            || checker.calls.get() == 0
            || resolved.signer_validity().0 > SIGNED
            || resolved.signer_validity().1 < SIGNED
            || resolved.anchor_validity().0 > now
            || resolved.anchor_validity().1 < now
        {
            return Err(InvariantReason::RejectionReason.into());
        }
        let (key, context) = resolved
            .into_key_and_context()
            .map_err(|_| InvariantReason::Cleanup)?;
        let leaf = context
            .decision()
            .chain()
            .and_then(|chain| chain.certs.first())
            .ok_or(InvariantReason::BytePreservation)?;
        let spki = ssi_x509::parse_subject_public_key_info_der(&leaf.spki_der)
            .map_err(|_| InvariantReason::BytePreservation)?;
        if key.as_slice() != spki.public_key.as_ref()
            || !matches!(key.len(), 65 | 97 | 133)
            || key.first() != Some(&4)
            || context.evaluated_at() != now
            || context.scope() != scope
            || context.decision().outcome() != TrustOutcome::Trusted
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let chain = context
            .decision()
            .chain()
            .ok_or(InvariantReason::BytePreservation)?;
        if chain.certs.first().map(|c| c.der.as_slice()) != Some(bytes)
            || chain.certs.last().map(|c| c.der.as_slice()) != Some(ROOT)
        {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    Ok(())
}

fn exercise_mdl_provision(
    bytes: &[u8],
    reason: Option<StatusCheckError>,
    now: u64,
) -> Result<(), InvariantError> {
    let checker = Status {
        reason,
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let source = TrustSourceEvidence {
        source_id: [1; 32],
        snapshot_id: [2; 32],
    };
    let provision = IssuerTrustProvision::mdl_from_iaca_der(
        &[ROOT],
        source,
        IssuerStatusSources {
            ocsp: None,
            crl: Some(&checker),
            ocsp_policy: OcspPolicy::default(),
            soft_fail: SoftFailMode::Strict,
        },
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let presented = Zeroizing::new(vec![bytes.to_vec()]);
    let result = provision
        .with_presentation(now, |scope, status, path| {
            resolve_ssi_issuer_path(
                &presented,
                path.at_signing_time(SIGNED)?,
                SIGNED,
                now,
                scope,
                &SsiCertificateSignatures,
                status,
            )
        })
        .map_err(|_| InvariantReason::VersionBoundary)?;
    if checker.calls.get() > 0 && checker.time.get() != now {
        return Err(InvariantReason::VersionBoundary.into());
    }
    if let Ok(resolved) = result {
        let (_, context) = resolved
            .into_key_and_context()
            .map_err(|_| InvariantReason::Cleanup)?;
        let chain = context
            .decision()
            .chain()
            .ok_or(InvariantReason::BytePreservation)?;
        let leaf = chain
            .certs
            .first()
            .ok_or(InvariantReason::BytePreservation)?;
        if leaf.serial.is_empty()
            || leaf.serial.iter().all(|byte| *byte == 0)
            || reason.is_some()
            || checker.calls.get() != 1
        {
            return Err(InvariantReason::RejectionReason.into());
        }
        if leaf.der.as_slice() != bytes
            || chain
                .certs
                .last()
                .map(|certificate| certificate.der.as_slice())
                != Some(ROOT)
            || context.scope() != IssuerCertificateScope::MobileDrivingLicence
            || context.evaluated_at() != now
            || context.decision().outcome() != TrustOutcome::Trusted
            || context.decision().evidence().source != Some(source)
            || u64::try_from(context.configuration().now.unix_timestamp()).ok() != Some(SIGNED)
        {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    Ok(())
}
