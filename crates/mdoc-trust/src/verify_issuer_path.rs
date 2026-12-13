// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_certificate_path::{resolve_selected_path, timestamp};
use crate::{IssuerCertificateScope, IssuerTrustError, IssuerTrustErrorReason, ResolvedIssuerPath};
use ssi_revocation::StatusChecker;
use ssi_trust::{SignatureVerifier, TrustConfig};
use ssi_x509::{PublicKeyProfile, parse_subject_public_key_info_der};

const P256_PUBLIC_KEY_BYTES: usize = 65;
const P384_PUBLIC_KEY_BYTES: usize = 97;
const P521_PUBLIC_KEY_BYTES: usize = 133;
const SEC1_UNCOMPRESSED: u8 = 4;

/// Resolve an actual issuerAuth chain using SSI's existing path/status engine.
/// Configuration must be at the supplied tentative MSO signing time and select
/// explicit certificate-purpose/profile and required leaf/intermediate status.
/// The selected IACA must additionally be valid at current presentation time.
/// A candidate signing timestamp is not authenticated until SSI verifies issuerAuth.
/// No profile preset, network fetch, CRL/OCSP engine or native provider is invented.
/// # Errors
/// Returns fixed configuration/time/path/status/key/scope and allocation reasons.
pub fn resolve_ssi_issuer_path(
    presented: &[Vec<u8>],
    configuration: TrustConfig,
    unverified_signed: u64,
    now: u64,
    scope: IssuerCertificateScope,
    signatures: &dyn SignatureVerifier,
    status: &dyn StatusChecker,
) -> Result<ResolvedIssuerPath, IssuerTrustError> {
    let context = resolve_selected_path(
        presented,
        configuration,
        unverified_signed,
        now,
        scope,
        signatures,
        status,
    )?;
    let chain = context
        .decision()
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
    let anchor_start = timestamp(anchor.not_before.unix_timestamp())?;
    let anchor_end = timestamp(anchor.not_after.unix_timestamp())?;
    // SSI already extracted this exact SPKI while parsing the original leaf.
    // Inspect its component bound without narrowing the accepted certificate size.
    let spki = parse_subject_public_key_info_der(&leaf.spki_der)
        .map_err(|_| IssuerTrustErrorReason::CertificateRejected)?;
    let key = spki.public_key.into_zeroizing();
    // The exact named curve is retained by the original certificate profile.
    // An OID/length check selects a supported lane; SSI/COSE still validate the
    // mathematical point and bind it to the actual issuerAuth registration.
    let PublicKeyProfile::Ec {
        curve: Some(curve), ..
    } = &leaf.profile.public_key
    else {
        return Err(IssuerTrustErrorReason::UnsupportedIssuerKey.into());
    };
    let expected = match curve.as_str() {
        "1.2.840.10045.3.1.7" => P256_PUBLIC_KEY_BYTES,
        "1.3.132.0.34" => P384_PUBLIC_KEY_BYTES,
        "1.3.132.0.35" => P521_PUBLIC_KEY_BYTES,
        _ => return Err(IssuerTrustErrorReason::UnsupportedIssuerKey.into()),
    };
    if key.len() != expected || key.first() != Some(&SEC1_UNCOMPRESSED) {
        return Err(IssuerTrustErrorReason::UnsupportedIssuerKey.into());
    }
    let start = timestamp(leaf.not_before.unix_timestamp())?;
    let end = timestamp(leaf.not_after.unix_timestamp())?;
    Ok(ResolvedIssuerPath {
        public_key: key,
        signer_validity: (start, end),
        anchor_validity: (anchor_start, anchor_end),
        context: Some(context),
    })
}
