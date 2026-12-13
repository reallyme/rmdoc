// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::IsoEncodingProfile;
use mdoc_trust::{
    IssuerCertificateScope, SsiCertificateSignatures, SsiIssuerTrustContext,
    resolve_ssi_issuer_path, verify_iaca_link_certificate_profile, verify_mdl_iaca_certificate,
};
use ssi_revocation::{StatusCheckError, StatusChecker};
use ssi_x509::{X509Certificate, parse_cert_der};
use std::cell::Cell;
use zeroize::Zeroizing;

const NOW: u64 = 1_700_000_200;
const SIGNED: u64 = 1_700_000_180;
const SELECTOR_BYTES: usize = 3;
const OLD: &[u8] = include_bytes!("../seeds/iaca_link/old-root-der");
const OLD_SIGNER: &[u8] = include_bytes!("../seeds/iaca_link/old-signer-der");
const NEW_ROOTS: [&[u8]; 2] = [
    include_bytes!("../seeds/iaca_link/same-root-der"),
    include_bytes!("../seeds/iaca_link/changed-root-der"),
];
const NEW_SIGNERS: [&[u8]; 2] = [
    include_bytes!("../seeds/iaca_link/same-signer-der"),
    include_bytes!("../seeds/iaca_link/changed-signer-der"),
];

struct Status<'a> {
    der: &'a [u8],
    reason: Option<StatusCheckError>,
    calls: Cell<u32>,
}
impl StatusChecker for Status<'_> {
    fn check(&self, certificate: &X509Certificate, at: u64) -> Result<(), StatusCheckError> {
        if certificate.der != self.der || at != NOW {
            return Err(StatusCheckError::InvalidList);
        }
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(StatusCheckError::Unavailable)?,
        );
        self.reason.map_or(Ok(()), Err)
    }
}

fn context(root: &[u8], signer: &[u8]) -> Result<SsiIssuerTrustContext, InvariantError> {
    let mut configuration = crate::exercise_issuer_trust::configuration()?;
    configuration.trust_roots =
        vec![parse_cert_der(root).map_err(|_| InvariantReason::InvalidSchema)?];
    configuration.now = time::OffsetDateTime::from_unix_timestamp(
        i64::try_from(SIGNED).map_err(|_| InvariantReason::InvalidSchema)?,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    configuration.policy.require_positive_leaf_serial = true;
    let presented = Zeroizing::new(vec![signer.to_vec()]);
    let status = Status {
        der: signer,
        reason: None,
        calls: Cell::new(0),
    };
    Ok(resolve_ssi_issuer_path(
        &presented,
        configuration,
        SIGNED,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &status,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?
    .into_key_and_context()
    .map_err(|_| InvariantReason::InvalidSchema)?
    .1)
}

/// Exercise authenticated Table B.2 fields against real old/new IACA owners.
/// Three selectors choose the new root, edition and current status; remaining
/// bytes are arbitrary link DER. Successful receipts must bind exact names/SPKI,
/// original DER, required current status and distinct signing/current snapshots.
/// # Errors
/// Return fixed oracle failures without retaining or reporting certificate text.
pub fn exercise_iaca_link(input: &[u8]) -> Result<bool, InvariantError> {
    if input.len() < SELECTOR_BYTES || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(false);
    }
    let (selectors, bytes) = input
        .split_at_checked(SELECTOR_BYTES)
        .ok_or(InvariantReason::InvalidSchema)?;
    let [root, edition, status] = selectors else {
        return Err(InvariantReason::InvalidSchema.into());
    };
    let root = usize::from(root % 2);
    let edition = if edition & 1 == 0 {
        IsoEncodingProfile::Iso2021
    } else {
        IsoEncodingProfile::Edition2Draft
    };
    let reason = match status % 6 {
        0 => None,
        1 => Some(StatusCheckError::Revoked),
        2 => Some(StatusCheckError::Suspended),
        3 => Some(StatusCheckError::Unknown),
        4 => Some(StatusCheckError::Unavailable),
        _ => Some(StatusCheckError::InvalidSignature),
    };
    let old_context = context(OLD, OLD_SIGNER)?;
    let new_context = context(
        NEW_ROOTS.get(root).ok_or(InvariantReason::InvalidSchema)?,
        NEW_SIGNERS
            .get(root)
            .ok_or(InvariantReason::InvalidSchema)?,
    )?;
    let old = verify_mdl_iaca_certificate(&old_context, edition)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let new = verify_mdl_iaca_certificate(&new_context, edition)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let status = Status {
        der: bytes,
        reason,
        calls: Cell::new(0),
    };
    let Ok(receipt) =
        verify_iaca_link_certificate_profile(&old, &new, bytes, &SsiCertificateSignatures, &status)
    else {
        return Ok(false);
    };
    if !core::ptr::eq(receipt.old_iaca(), &old)
        || !core::ptr::eq(receipt.new_iaca(), &new)
        || receipt.certificate().der != bytes
        || receipt.certificate().issuer_der != old.certificate().subject_der
        || receipt.certificate().subject_der != new.certificate().issuer_der
        || receipt.certificate().spki_der != new.certificate().spki_der
        || reason.is_some()
        || status.calls.get() != 1
        || new.context().evaluated_at() != NOW
        || u64::try_from(new.context().configuration().now.unix_timestamp()).ok() != Some(SIGNED)
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(true)
}
