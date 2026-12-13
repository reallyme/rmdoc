// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::ResponseDocument;
use mdoc_mdl::{
    ApprovedMdlIssuer, EvidenceWindow, IssuerAuthorization, MdlIssuerSubject,
    MdlIssuerTrustProvider, ProfileKind, ProfileTrustErrorReason,
};
use mdoc_trust::{
    IssuerCertificateScope, IssuerTrustError, IssuerTrustErrorReason, SsiCertificateSignatures,
    resolve_ssi_issuer_path,
};
use mdoc_verifier::RequestIssuerPolicy;
use ssi_mdoc::MdocCertificatePathValidation;

pub(crate) struct Issuers;
impl RequestIssuerPolicy for Issuers {
    fn scope(&self, _: &ResponseDocument<'_>) -> Result<IssuerCertificateScope, IssuerTrustError> {
        Ok(IssuerCertificateScope::MobileDrivingLicence)
    }
    fn configuration(
        &self,
        _: &ResponseDocument<'_>,
        signed: u64,
    ) -> Result<ssi_trust::TrustConfig, IssuerTrustError> {
        configuration(signed)
    }
}
fn configuration(signed: u64) -> Result<ssi_trust::TrustConfig, IssuerTrustError> {
    fn invalid<E>(_: E) -> IssuerTrustErrorReason {
        IssuerTrustErrorReason::ProviderContract
    }
    let mut config = crate::exercise_issuer_trust::configuration().map_err(invalid)?;
    config.now = time::OffsetDateTime::from_unix_timestamp(i64::try_from(signed).map_err(invalid)?)
        .map_err(invalid)?;
    config.trust_roots = vec![
        ssi_x509::parse_cert_der(include_bytes!(
            "../../vectors/issuer-trust/profile-root.der"
        ))
        .map_err(invalid)?,
    ];
    config.policy.require_positive_leaf_serial = true;
    Ok(config)
}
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
            configuration(signed).map_err(invalid)?,
            signed,
            now,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &crate::exercise_issuer_trust::Status {
                reason: None,
                calls: std::cell::Cell::new(0),
                time: std::cell::Cell::new(0),
            },
        )
        .map_err(invalid)?;
        let (not_before_unix, not_after_unix) = path.signer_validity();
        let (iaca_not_before_unix, iaca_not_after_unix) = path.anchor_validity();
        let (public_key, context) = path.into_key_and_context().map_err(invalid)?;
        let fields = mdoc_trust::verify_mdl_issuer_certificate_profile(
            &context,
            if profile == ProfileKind::Edition2Draft {
                mdoc_core::IsoEncodingProfile::Edition2Draft
            } else {
                mdoc_core::IsoEncodingProfile::Iso2021
            },
        )
        .map_err(invalid)?;
        let subject = MdlIssuerSubject::new(
            fields.signer().country().map_err(invalid)?,
            fields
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
