// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::IsoEncodingProfile;
use mdoc_trust::{
    IssuerCertificateScope, ReaderCaServiceContext, ReaderCaServiceErrorReason,
    ReaderCaServiceProvider, ReaderIssuingAuthorityKind, ReaderOcspRequirement,
    SsiCertificateSignatures, resolve_ssi_issuer_path, resolve_ssi_reader_credential,
    verify_mdl_document_signer_details, verify_mdl_document_signer_fields,
    verify_mdl_issuer_certificate_profile, verify_reader_certificate_details,
    verify_reader_certificate_profile,
};
use ssi_revocation::StatusCheckError;
use ssi_x509::{
    ExtendedKeyUsagePurpose, ObjectIdentifier, parse_cert_der,
    projections::{CertificateProjections, DistributionPointNameProjection, GeneralNameValue},
    validate_certificate_general_name_uri, validate_general_name_mailbox,
};
use std::cell::Cell;
use zeroize::Zeroizing;

const ROOT: &[u8] = include_bytes!("../seeds/certificate_details/root-der");
const NOW: u64 = 1_700_000_200;
const SELECTOR_BYTES: usize = 4;

/// Nonidentifying observation used to prove that signed retained seeds reach checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateDetailsOracleOutcome {
    /// Parsing, path, status, configuration or certificate fields rejected.
    Rejected,
    /// Actual signer context and original-DER details were bound.
    Signer,
    /// Actual reader credential and issuing-policy owner were bound.
    Reader,
}

struct Provider<'a> {
    leaf: &'a [u8],
    kind: u8,
}
impl ReaderCaServiceProvider for Provider<'_> {
    fn ocsp_requirement(
        &self,
        _: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason> {
        Ok(ReaderOcspRequirement::NotOffered)
    }
    fn issuing_authority_kind(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderIssuingAuthorityKind, ReaderCaServiceErrorReason> {
        if context.reader_certificate().der != self.leaf
            || context.issuing_ca().der != ROOT
            || context.evaluated_at() != NOW
        {
            return Err(ReaderCaServiceErrorReason::Rejected);
        }
        match self.kind {
            0 => Ok(ReaderIssuingAuthorityKind::Iaca),
            1 => Ok(ReaderIssuingAuthorityKind::OtherReaderCa),
            2 => Ok(ReaderIssuingAuthorityKind::Unknown),
            _ => Err(ReaderCaServiceErrorReason::Unavailable),
        }
    }
}

/// Exercise signed original subject/contact/CRL details under actual SSI context.
/// Four selector bytes choose role, status, CA classification and serial policy;
/// the remaining input is arbitrary DER. Native cryptographic verification and
/// required status checks precede every successful detail receipt.
/// # Errors
/// Return fixed owner, source, status or policy invariant failures without input data.
pub fn exercise_certificate_details(
    input: &[u8],
) -> Result<CertificateDetailsOracleOutcome, InvariantError> {
    use CertificateDetailsOracleOutcome::{Reader, Rejected, Signer};
    if input.len() < SELECTOR_BYTES || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(Rejected);
    }
    let selectors = input
        .get(..SELECTOR_BYTES)
        .ok_or(InvariantReason::InvalidSchema)?;
    let bytes = input
        .get(SELECTOR_BYTES..)
        .ok_or(InvariantReason::InvalidSchema)?;
    let reader = selectors
        .first()
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 2
        != 0;
    let status = selectors
        .get(1)
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 3;
    let authority = selectors
        .get(2)
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 4;
    let positive = selectors
        .get(3)
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 2
        == 0;
    let mut cfg = crate::exercise_issuer_trust::configuration()?;
    cfg.trust_roots = vec![parse_cert_der(ROOT).map_err(|_| InvariantReason::InvalidSchema)?];
    cfg.now = time::OffsetDateTime::from_unix_timestamp(
        i64::try_from(NOW).map_err(|_| InvariantReason::InvalidSchema)?,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    cfg.policy.require_positive_leaf_serial = positive;
    if reader {
        cfg.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
            ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(InvariantReason::InvalidSchema)?,
        )];
    }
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
    let outcome = if reader {
        let Ok(credential) = resolve_ssi_reader_credential(
            &presented,
            cfg,
            NOW,
            &SsiCertificateSignatures,
            &checker,
        ) else {
            return Ok(Rejected);
        };
        let provider = Provider {
            leaf: bytes,
            kind: authority,
        };
        let Ok(details) = verify_reader_certificate_details(&credential, &provider) else {
            return Ok(Rejected);
        };
        if authority > 1
            || !core::ptr::eq(details.credential(), &credential)
            || details.projections().der() != bytes
            || details.projections().der().as_ptr()
                != credential
                    .decision()
                    .chain()
                    .and_then(|chain| chain.certs.first())
                    .ok_or(InvariantReason::BytePreservation)?
                    .der
                    .as_ptr()
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        verify_received_name_syntax(details.projections())?;
        for edition in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let profile = verify_reader_certificate_profile(&credential, &provider, edition)
                .map_err(|_| InvariantReason::RejectionReason)?;
            if !core::ptr::eq(profile.credential(), &credential)
                || !core::ptr::eq(profile.ocsp().credential(), &credential)
                || profile.profile() != edition
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
        Reader
    } else {
        let Ok(resolved) = resolve_ssi_issuer_path(
            &presented,
            cfg,
            NOW,
            NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &checker,
        ) else {
            return Ok(Rejected);
        };
        let (_key, context) = resolved
            .into_key_and_context()
            .map_err(|_| InvariantReason::ProviderFailure)?;
        let Ok(fields) = verify_mdl_document_signer_fields(&context) else {
            return Ok(Rejected);
        };
        let Ok(details) = verify_mdl_document_signer_details(&fields) else {
            return Ok(Rejected);
        };
        if !core::ptr::eq(details.fields(), &fields)
            || details.projections().der() != bytes
            || details.projections().der().as_ptr() != fields.certificate().der.as_ptr()
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        verify_received_name_syntax(details.projections())?;
        for edition in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let profile = verify_mdl_issuer_certificate_profile(&context, edition)
                .map_err(|_| InvariantReason::RejectionReason)?;
            if !core::ptr::eq(profile.iaca().context(), &context)
                || !core::ptr::eq(profile.signer().context(), &context)
                || profile.iaca().certificate().der != ROOT
                || profile.signer_projections().der().as_ptr() != fields.certificate().der.as_ptr()
                || profile.iaca().profile() != edition
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
        Signer
    };
    if !positive || status != 0 || checker.calls.get() != 1 || checker.time.get() != NOW {
        return Err(InvariantReason::RejectionReason.into());
    }
    Ok(outcome)
}

fn verify_received_name_syntax(view: &CertificateProjections<'_>) -> Result<(), InvariantError> {
    if let Some(contacts) = view.issuer_alternative_names() {
        for name in contacts.names() {
            let result = match name.value() {
                GeneralNameValue::Rfc822Name(text) => validate_general_name_mailbox(text.as_str()),
                GeneralNameValue::UniformResourceIdentifier(text) => {
                    validate_certificate_general_name_uri(text.as_str())
                }
                _ => continue,
            };
            if result.is_err() {
                return Err(InvariantReason::RejectionReason.into());
            }
        }
    }
    if let Some(points) = view.crl_distribution_points() {
        for point in points.points() {
            let Some(DistributionPointNameProjection::FullName(names)) = point.distribution_point()
            else {
                return Err(InvariantReason::RejectionReason.into());
            };
            for name in names {
                let GeneralNameValue::UniformResourceIdentifier(text) = name.value() else {
                    return Err(InvariantReason::RejectionReason.into());
                };
                if validate_certificate_general_name_uri(text.as_str()).is_err() {
                    return Err(InvariantReason::RejectionReason.into());
                }
            }
        }
    }
    Ok(())
}
