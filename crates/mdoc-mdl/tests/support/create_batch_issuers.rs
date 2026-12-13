// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{IsoEncodingProfile, ResponseDocument};
use mdoc_mdl::{
    ApprovedMdlIssuer, EvidenceWindow, IssuerAuthorization, MdlIssuerSubject,
    MdlIssuerTrustProvider, ProfileKind, ProfileTrustErrorReason,
};
use mdoc_trust::{
    IssuerCertificateScope, IssuerTrustError, SsiCertificateSignatures, resolve_ssi_issuer_path,
};
use mdoc_verifier::RequestIssuerPolicy;
use ssi_mdoc::MdocCertificatePathValidation;
/// Exact supported fixture suite; production policy remains explicitly supplied.
pub const SUITES: &[mdoc_crypto::Sign1Suite] = &[mdoc_crypto::Sign1Suite::Es256P256];
pub struct Issuers;
impl RequestIssuerPolicy for Issuers {
    fn scope(&self, _: &ResponseDocument<'_>) -> Result<IssuerCertificateScope, IssuerTrustError> {
        Ok(IssuerCertificateScope::MobileDrivingLicence)
    }
    fn configuration(
        &self,
        _: &ResponseDocument<'_>,
        signed: u64,
    ) -> Result<ssi_trust::TrustConfig, IssuerTrustError> {
        crate::certificate::profiled(signed)
    }
}
// The synthetic issuer mapping is local test policy. Both paths really run SSI
// signatures, path/current-status policy and actual original certificate checks.
impl MdlIssuerTrustProvider for Issuers {
    fn validate_issuer(
        &self,
        chain: &[Vec<u8>],
        signed: u64,
        now: u64,
        profile: ProfileKind,
    ) -> Result<ApprovedMdlIssuer, ProfileTrustErrorReason> {
        fn invalid<E>(_: E) -> ProfileTrustErrorReason {
            ProfileTrustErrorReason::Contract
        }
        let path = resolve_ssi_issuer_path(
            chain,
            crate::certificate::profiled(signed).map_err(invalid)?,
            signed,
            now,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &crate::certificate::Status::new(None),
        )
        .map_err(invalid)?;
        let (not_before_unix, not_after_unix) = path.signer_validity();
        let (iaca_not_before_unix, iaca_not_after_unix) = path.anchor_validity();
        let (public_key, context) = path.into_key_and_context().map_err(invalid)?;
        let certificate = mdoc_trust::verify_mdl_issuer_certificate_profile(
            &context,
            if profile == ProfileKind::Edition2Draft {
                IsoEncodingProfile::Edition2Draft
            } else {
                IsoEncodingProfile::Iso2021
            },
        )
        .map_err(invalid)?;
        let subject = MdlIssuerSubject::new(
            certificate.signer().country().map_err(invalid)?,
            certificate
                .signer()
                .certificate_jurisdiction()
                .map_err(invalid)?,
            None,
        )
        .map_err(invalid)?;
        ApprovedMdlIssuer::new(
            MdocCertificatePathValidation {
                public_key,
                not_before_unix,
                not_after_unix,
                iaca_not_before_unix,
                iaca_not_after_unix,
            },
            subject,
            IssuerAuthorization::IsoDocumentSigner,
            EvidenceWindow::new(
                now.checked_sub(1)
                    .ok_or(ProfileTrustErrorReason::Contract)?,
                now,
                now.checked_add(3600)
                    .ok_or(ProfileTrustErrorReason::Contract)?,
            )
            .map_err(invalid)?,
        )
        .map_err(invalid)
    }
}
