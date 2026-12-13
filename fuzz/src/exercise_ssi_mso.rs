// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    IsoEncodingProfile, UnverifiedDeviceResponse, UnverifiedMso, match_device_key_authorizations,
    validate_iso_value,
};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_trust::{IssuerCertificateScope, IssuerTrustErrorReason, SsiCertificateSignatures};
use mdoc_verifier::{
    VerificationErrorReason, authenticate_ssi_issuer_with_trust, bind_ssi_authenticated_mso,
    prepare_ssi_issuer_input, verify_issuer_digests, verify_ssi_mso_content_bindings,
};
use ssi_revocation::StatusCheckError;
use std::cell::Cell;

/// Exercise exact authenticated MSO recovery and actual-source content binding.
/// One selector byte chooses profile, status rejection and expired presentation;
/// the remainder is an arbitrary response. The expected raw payload is selected
/// independently from the original COSE array through shared codec receipts.
/// Existing core validators/providers define component behavior; this oracle
/// checks composition, byte preservation and ownership, not new cryptography.
/// # Errors
/// Returns fixed source, status, byte preservation or rejection invariants.
pub fn exercise_ssi_mso(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let Some((&flags, bytes)) = input.split_first() else {
        return Ok(());
    };
    let profile = if flags & 1 == 0 {
        IsoEncodingProfile::Iso2021
    } else {
        IsoEncodingProfile::Edition2Draft
    };
    let Ok(root) = UnverifiedDeviceResponse::parse::<4096>(bytes, profile) else {
        return Ok(());
    };
    let Some(document) = root
        .document_at(0)
        .map_err(|_| InvariantReason::ProviderFailure)?
    else {
        return Ok(());
    };
    let Ok(input) = prepare_ssi_issuer_input(&document) else {
        return Ok(());
    };
    let status = crate::exercise_issuer_trust::Status {
        reason: match flags & 6 {
            0 => None,
            2 => Some(StatusCheckError::Revoked),
            _ => Some(StatusCheckError::Unavailable),
        },
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let now = if flags & 8 == 0 {
        1_700_000_200
    } else {
        1_700_007_200
    };
    let authenticated = authenticate_ssi_issuer_with_trust(
        &input,
        now,
        IssuerCertificateScope::MobileDrivingLicence,
        |_| {
            crate::exercise_issuer_trust::configuration()
                .map_err(|_| IssuerTrustErrorReason::ProviderContract.into())
        },
        &SsiCertificateSignatures,
        &status,
    );
    let Ok(issuer) = authenticated else {
        return Ok(());
    };
    if status.reason.is_some()
        || flags & 8 != 0
        || status.calls.get() != 1
        || status.time.get() != now
    {
        return Err(InvariantReason::RejectionReason.into());
    }
    let array = validate_iso_value::<4096>(
        document.issuer_signed().unverified_issuer_auth_cbor(),
        profile,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let payload = array
        .children()
        .map_err(|_| InvariantReason::InvalidSchema)?
        .nth(2)
        .ok_or(InvariantReason::InvalidSchema)?
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let payload = payload
        .frame()
        .as_bytes()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let expected = UnverifiedMso::parse::<4096>(payload, profile).and_then(|mso| {
        mso.version().ensure_supported_major()?;
        mso.version()
            .ensure_major_not_newer_than(document.response().version())?;
        Ok(mso)
    });
    let raw = bind_ssi_authenticated_mso(&issuer);
    if let Err(expected) = expected {
        if raw.err().map(|e| e.reason()) != Some(VerificationErrorReason::Reader(expected)) {
            return Err(InvariantReason::RejectionReason.into());
        }
        return Ok(());
    }
    let parsed = expected.map_err(|_| InvariantReason::InvalidSchema)?;
    let times = parsed.validity_info();
    // An independently selected successful RFC 3339 whole-second UTC projection
    // has exactly 20 bytes. Calendar validity is supplied by the SSI proof.
    if [times.signed(), times.valid_from(), times.valid_until()]
        .into_iter()
        .chain(times.expected_update())
        .any(|time| {
            time.unvalidated_text().len() != 20
                || time.unvalidated_text().as_bytes().last() != Some(&b'Z')
        })
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    let raw = raw.map_err(|_| InvariantReason::ProviderFailure)?;
    if raw.as_encoded() != payload
        || !core::ptr::eq(raw.issuer(), &issuer)
        || status.calls.get() != 1
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    let view = raw.view().map_err(|_| InvariantReason::ProviderFailure)?;
    if !core::ptr::eq(view.owner(), &raw)
        || view.mso().as_encoded() != payload
        || view.mso().document_type().as_str() != document.document_type().as_str()
        || view.mso().device_key_info().as_encoded() != parsed.device_key_info().as_encoded()
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    let expected = verify_issuer_digests(
        &ReallyMeCrypto,
        parsed.value_digests(),
        document.issuer_signed().namespaces(),
    )
    .and_then(|_| {
        match_device_key_authorizations(
            parsed.device_key_info().key_authorizations(),
            document.device_signed().namespaces(),
        )
        .map_err(Into::into)
    });
    let result = verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view);
    if result.as_ref().err().map(|e| e.reason()) != expected.as_ref().err().map(|e| e.reason()) {
        return Err(InvariantReason::RejectionReason.into());
    }
    if let Ok(bindings) = result {
        if !core::ptr::eq(bindings.authenticated_mso(), &view)
            || !core::ptr::eq(
                bindings.issuer_integrity().value_digests(),
                view.mso().value_digests(),
            )
            || !core::ptr::eq(
                bindings.device_authorizations().device_namespaces(),
                document.device_signed().namespaces(),
            )
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        crate::exercise_device_signature::exercise_device_signature(&bindings, flags)?;
    }
    Ok(())
}
