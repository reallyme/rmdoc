// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_trust::{
    IssuerTrustErrorReason, ReaderCredentialErrorReason as Reason, SsiCertificateSignatures,
    resolve_ssi_reader_credential,
};
use ssi_revocation::StatusCheckError;
use ssi_trust::StatusRequirement;
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier, parse_cert_der};
use std::cell::Cell;
const ROOT: &[u8] = include_bytes!("../seeds/reader_credential/root-der");
/// Check reader credential source, clock/status and configuration invariants.
/// Three test selector bytes choose policy, status and evaluation time; remaining
/// bytes are arbitrary DER. Component certificate/profile checks retain their
/// independent signed permanent fixtures; this oracle checks their composition.
/// # Errors
/// Returns fixed rejection, time, key/source or ownership invariant failures.
pub fn exercise_reader_credential(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() < 3 || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let policy = input
        .first()
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 5;
    let status = input
        .get(1)
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 3;
    let now = match input
        .get(2)
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 3
    {
        0 => 1_700_000_200,
        1 => 1_700_100_200,
        _ => 1_699_999_000,
    };
    let bytes = input.get(3..).ok_or(InvariantReason::InvalidSchema)?;
    let mut cfg = crate::exercise_issuer_trust::configuration()?;
    cfg.trust_roots = vec![parse_cert_der(ROOT).map_err(|_| InvariantReason::InvalidSchema)?];
    cfg.now = time::OffsetDateTime::from_unix_timestamp(
        i64::try_from(now).map_err(|_| InvariantReason::InvalidSchema)?,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    cfg.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
        ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(InvariantReason::InvalidSchema)?,
    )];
    cfg.policy.require_positive_leaf_serial = true;
    let expected = match policy {
        1 => {
            cfg.policy.required_leaf_eku_any_of.clear();
            Some(Reason::ConfigurationRejected)
        }
        2 => {
            cfg.policy.require_positive_leaf_serial = false;
            Some(Reason::ConfigurationRejected)
        }
        3 => {
            cfg.evaluation.status_policy.leaf = StatusRequirement::Optional;
            Some(Reason::CertificatePath(
                IssuerTrustErrorReason::ConfigurationRejected.into(),
            ))
        }
        4 => {
            cfg.now += time::Duration::SECOND;
            Some(Reason::CertificatePath(
                IssuerTrustErrorReason::SigningTimeMismatch.into(),
            ))
        }
        _ => None,
    };
    let checker = crate::exercise_issuer_trust::Status {
        reason: match status {
            0 => None,
            1 => Some(StatusCheckError::Revoked),
            _ => Some(StatusCheckError::Unavailable),
        },
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let mut presented = zeroize::Zeroizing::new(bytes.to_vec());
    let certificates = zeroize::Zeroizing::new(vec![core::mem::take(&mut *presented)]);
    let result =
        resolve_ssi_reader_credential(&certificates, cfg, now, &SsiCertificateSignatures, &checker);
    if let Some(expected) = expected {
        if result.err().map(|e| e.reason()) != Some(expected) || checker.calls.get() != 0 {
            return Err(InvariantReason::RejectionReason.into());
        }
        return Ok(());
    }
    if let Ok(credential) = result {
        if status != 0
            || checker.calls.get() != 1
            || checker.time.get() != now
            || credential.evaluated_at() != now
        {
            return Err(InvariantReason::RejectionReason.into());
        }
        let chain = credential
            .decision()
            .chain()
            .ok_or(InvariantReason::BytePreservation)?;
        let leaf = chain
            .certs
            .first()
            .ok_or(InvariantReason::BytePreservation)?;
        let root = chain
            .certs
            .last()
            .ok_or(InvariantReason::BytePreservation)?;
        if leaf.der != bytes
            || root.der != ROOT
            || credential.configuration().now.unix_timestamp()
                != i64::try_from(now).map_err(|_| InvariantReason::InvalidSchema)?
            || leaf.not_before.unix_timestamp()
                > i64::try_from(now).map_err(|_| InvariantReason::InvalidSchema)?
            || leaf.not_after.unix_timestamp()
                < i64::try_from(now).map_err(|_| InvariantReason::InvalidSchema)?
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let spki = ssi_x509::certificate_subject_public_key_info(bytes)
            .map_err(|_| InvariantReason::ProviderFailure)?;
        let key = spki.public_key.into_zeroizing();
        let expected = match &leaf.profile.public_key {
            ssi_x509::PublicKeyProfile::Ec {
                curve: Some(curve), ..
            } => match curve.as_str() {
                "1.2.840.10045.3.1.7" => (mdoc_trust::ReaderSignatureSuite::Es256P256, 65),
                "1.3.132.0.34" => (mdoc_trust::ReaderSignatureSuite::Es384P384, 97),
                "1.3.132.0.35" => (mdoc_trust::ReaderSignatureSuite::Es512P521, 133),
                _ => return Err(InvariantReason::RejectionReason.into()),
            },
            _ => return Err(InvariantReason::RejectionReason.into()),
        };
        if credential.signature_suite() != expected.0
            || key.len() != expected.1
            || key.first() != Some(&4)
        {
            return Err(InvariantReason::RejectionReason.into());
        }
        if credential.public_key_bytes() != key.as_slice() {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    Ok(())
}
