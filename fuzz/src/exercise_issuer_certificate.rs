// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_mdl::{
    IssuerSubjectClaimStatus, MdlDocument, ProfileErrorReason, bind_mdl_issuer_certificate,
};
use mdoc_trust::{
    DocumentSignerFieldsErrorReason, IssuerCertificateScope, IssuerTrustErrorReason,
    SsiCertificateSignatures,
};
use mdoc_verifier::{
    authenticate_ssi_issuer_with_trust, bind_ssi_authenticated_mso, prepare_ssi_issuer_input,
    verify_ssi_mso_content_bindings,
};
use ssi_revocation::StatusCheckError;
use ssi_x509::parse_cert_der;
use std::cell::Cell;

const SELECTOR_BYTES: usize = 4;
const NOW: u64 = 1_700_000_200;
const ROOTS: [&[u8]; 4] = [
    include_bytes!("../seeds/issuer_certificate/anchor-0"),
    include_bytes!("../seeds/issuer_certificate/anchor-1"),
    include_bytes!("../seeds/issuer_certificate/anchor-2"),
    include_bytes!("../seeds/issuer_certificate/anchor-3"),
];

/// Non-identifying oracle disposition, deliberately safe to copy and compare.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuerCertificateOracleOutcome {
    /// An untrusted, malformed or unsupported input produced no subject receipt.
    Rejected,
    /// A sealed receipt retained the actual owners and these disclosed-claim states.
    Bound {
        /// Country matching remains separate from country non-disclosure.
        country: IssuerSubjectClaimStatus,
        /// Exact subdivision matching remains separate from a country-prefix check.
        jurisdiction: IssuerSubjectClaimStatus,
    },
}

/// Exercise real issuer signature/path/content composition before subject binding.
/// Four selector bytes choose scope/serial policy, status, encoding and an anchor;
/// the remainder is a synthetic DeviceResponse. No selector is verification proof.
/// # Errors
/// Return fixed oracle failures for owner, source, policy or status inconsistencies.
pub fn exercise_issuer_certificate(
    input: &[u8],
) -> Result<IssuerCertificateOracleOutcome, InvariantError> {
    use IssuerCertificateOracleOutcome::Rejected;
    if input.len() < SELECTOR_BYTES || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(Rejected);
    }
    let (selectors, bytes) = input
        .split_at_checked(SELECTOR_BYTES)
        .ok_or(InvariantReason::InvalidSchema)?;
    let [policy, status, profile, anchor] = selectors else {
        return Err(InvariantReason::InvalidSchema.into());
    };
    let scope = if policy & 1 == 0 {
        IssuerCertificateScope::MobileDrivingLicence
    } else {
        IssuerCertificateScope::GenericMdoc
    };
    let positive = policy & 2 == 0;
    let profile = if profile & 1 == 0 {
        IsoEncodingProfile::Iso2021
    } else {
        IsoEncodingProfile::Edition2Draft
    };
    let checker = crate::exercise_issuer_trust::Status {
        reason: match status % 3 {
            0 => None,
            1 => Some(StatusCheckError::Revoked),
            _ => Some(StatusCheckError::Unavailable),
        },
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let Ok(response) = UnverifiedDeviceResponse::parse::<4096>(bytes, profile) else {
        return Ok(Rejected);
    };
    let Some(document) = response
        .document_at(0)
        .map_err(|_| InvariantReason::InvalidSchema)?
    else {
        return Ok(Rejected);
    };
    let Ok(mdl) = MdlDocument::parse(&document) else {
        return Ok(Rejected);
    };
    let Ok(input) = prepare_ssi_issuer_input(&document) else {
        return Ok(Rejected);
    };
    let root = ROOTS
        .get(usize::from(anchor % 4))
        .ok_or(InvariantReason::InvalidSchema)?;
    let Ok(issuer) = authenticate_ssi_issuer_with_trust(
        &input,
        NOW,
        scope,
        |signed| {
            let mut cfg = crate::exercise_issuer_trust::configuration()
                .map_err(|_| IssuerTrustErrorReason::ProviderContract)?;
            cfg.trust_roots =
                vec![parse_cert_der(root).map_err(|_| IssuerTrustErrorReason::ProviderContract)?];
            cfg.now = time::OffsetDateTime::from_unix_timestamp(
                i64::try_from(signed).map_err(|_| IssuerTrustErrorReason::InvalidTime)?,
            )
            .map_err(|_| IssuerTrustErrorReason::InvalidTime)?;
            cfg.policy.require_positive_leaf_serial = positive;
            Ok(cfg)
        },
        &SsiCertificateSignatures,
        &checker,
    ) else {
        return Ok(Rejected);
    };
    if status % 3 != 0 || checker.calls.get() != 1 || checker.time.get() != NOW {
        return Err(InvariantReason::RejectionReason.into());
    }
    let Ok(mso) = bind_ssi_authenticated_mso(&issuer) else {
        return Ok(Rejected);
    };
    let Ok(view) = mso.view() else {
        return Ok(Rejected);
    };
    let Ok(content) = verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view) else {
        return Ok(Rejected);
    };
    let expected = if scope == IssuerCertificateScope::GenericMdoc {
        Some(DocumentSignerFieldsErrorReason::ScopeRejected)
    } else if !positive {
        Some(DocumentSignerFieldsErrorReason::ConfigurationRejected)
    } else {
        None
    };
    let binding = match bind_mdl_issuer_certificate(&mdl, &content) {
        Ok(binding) => binding,
        Err(error) => {
            if let Some(expected) = expected
                && error.reason() != ProfileErrorReason::CertificateFields(expected.into())
            {
                return Err(InvariantReason::RejectionReason.into());
            }
            return Ok(Rejected);
        }
    };
    if expected.is_some()
        || !core::ptr::eq(binding.mdl(), &mdl)
        || !core::ptr::eq(binding.authenticated_content(), &content)
        || !core::ptr::eq(binding.signer_fields().context(), issuer.context())
        || !core::ptr::eq(
            binding.certificate_profile().iaca().context(),
            issuer.context(),
        )
        || binding.certificate_profile().iaca().profile() != profile
        || binding
            .certificate_profile()
            .signer_projections()
            .der()
            .as_ptr()
            != binding.signer_fields().certificate().der.as_ptr()
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    // A byte-equal view is a different source object. It cannot substitute for
    // the document whose issuer and exact MSO/item receipts were authenticated.
    let foreign = response
        .document_at(0)
        .map_err(|_| InvariantReason::ProviderFailure)?
        .ok_or(InvariantReason::InvalidSchema)?;
    let foreign = MdlDocument::parse(&foreign).map_err(|_| InvariantReason::ProviderFailure)?;
    if bind_mdl_issuer_certificate(&foreign, &content)
        .err()
        .map(|error| error.reason())
        != Some(ProfileErrorReason::ContextMismatch)
    {
        return Err(InvariantReason::RejectionReason.into());
    }
    Ok(IssuerCertificateOracleOutcome::Bound {
        country: binding.country_binding(),
        jurisdiction: binding.jurisdiction_binding(),
    })
}
