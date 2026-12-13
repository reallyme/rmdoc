// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_trust::{
    DocumentSignerFieldsErrorReason as Reason, IssuerCertificateScope, SsiCertificateSignatures,
    resolve_ssi_issuer_path, verify_mdl_document_signer_fields,
};
use ssi_revocation::StatusCheckError;
use ssi_x509::parse_cert_der;
use std::cell::Cell;
use zeroize::Zeroizing;

const ROOT: &[u8] = include_bytes!("../seeds/document_signer_fields/root-der");
const SIGNED: u64 = 1_700_000_000;
const NOW: u64 = 1_700_000_200;

/// Check supported signer-field source/scope/configuration and required-status gates.
/// Two selector bytes choose scope/serial policy and status; remaining bytes are DER.
/// # Errors
/// Return fixed source, policy, rejection or owner invariants without input values.
pub fn exercise_document_signer_fields(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() < 2 || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let policy = input
        .first()
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 4;
    let status = input
        .get(1)
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 3;
    let bytes = input.get(2..).ok_or(InvariantReason::InvalidSchema)?;
    let scope = if policy == 1 || policy == 3 {
        IssuerCertificateScope::GenericMdoc
    } else {
        IssuerCertificateScope::MobileDrivingLicence
    };
    let positive = policy < 2;
    let mut configuration = crate::exercise_issuer_trust::configuration()?;
    configuration.trust_roots =
        vec![parse_cert_der(ROOT).map_err(|_| InvariantReason::InvalidSchema)?];
    configuration.policy.require_positive_leaf_serial = positive;
    let checker = crate::exercise_issuer_trust::Status {
        reason: match status {
            0 => None,
            1 => Some(StatusCheckError::Revoked),
            _ => Some(StatusCheckError::Unavailable),
        },
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let mut leaf = Zeroizing::new(bytes.to_vec());
    let presented = Zeroizing::new(vec![core::mem::take(&mut *leaf)]);
    let Ok(resolved) = resolve_ssi_issuer_path(
        &presented,
        configuration,
        SIGNED,
        NOW,
        scope,
        &SsiCertificateSignatures,
        &checker,
    ) else {
        return Ok(());
    };
    if status != 0 || checker.calls.get() != 1 || checker.time.get() != NOW {
        return Err(InvariantReason::RejectionReason.into());
    }
    let (_key, context) = resolved
        .into_key_and_context()
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let result = verify_mdl_document_signer_fields(&context);
    let expected = if scope == IssuerCertificateScope::GenericMdoc {
        Some(Reason::ScopeRejected)
    } else if !positive {
        Some(Reason::ConfigurationRejected)
    } else {
        None
    };
    if let Some(expected) = expected {
        if result.err().map(|error| error.reason()) != Some(expected) {
            return Err(InvariantReason::RejectionReason.into());
        }
    } else if let Ok(fields) = result {
        let actual = context
            .decision()
            .chain()
            .ok_or(InvariantReason::BytePreservation)?
            .certs
            .first()
            .ok_or(InvariantReason::BytePreservation)?;
        if !core::ptr::eq(fields.context(), &context)
            || !core::ptr::eq(fields.certificate(), actual)
            || fields.certificate().der != bytes
            || context.evaluated_at() != NOW
        {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    Ok(())
}
