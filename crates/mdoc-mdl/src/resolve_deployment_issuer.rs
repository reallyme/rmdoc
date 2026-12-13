// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ApprovedMdlIssuer, DeploymentError, DeploymentErrorReason as Reason, DeploymentStatusTransport,
    EuropeanAcceptanceBasis, EuropeanAttestationKind, EvidenceWindow, FederalAcceptanceBasis,
    IssuerAuthorization, MdlIssuerSubject, MdlIssuerTrustProvider, ProfileKind,
    ProfileTrustErrorReason, SsiMdlDeployment,
};
use mdoc_core::{IsoEncodingProfile, ResponseDocument};
use mdoc_trust::{
    IssuerCertificateScope, IssuerStatusSources, IssuerTrustError, IssuerTrustErrorReason,
    IssuerTrustProvision,
};
use mdoc_verifier::RequestIssuerPolicy;
use rmdoc_proto::v1::{
    DeploymentEuropeanAttestation as Attestation, DeploymentEuropeanRecognition as Recognition,
    DeploymentIssuerQualification, DeploymentProfile as Profile,
};
use ssi_revocation::{OcspPolicy, SoftFailMode};
use ssi_trust::TrustConfig;

impl<T: DeploymentStatusTransport> SsiMdlDeployment<'_, T> {
    pub(crate) fn configuration_at(&self, signed: u64) -> Result<TrustConfig, DeploymentError> {
        let mut anchors: Vec<&[u8]> = Vec::new();
        anchors
            .try_reserve_exact(self.snapshot.message.issuers.len())
            .map_err(|_| Reason::Resource)?;
        for qualification in &self.snapshot.message.issuers {
            let der = qualification.iaca_certificate_der.as_ref();
            if !anchors.contains(&der) {
                anchors.push(der);
            }
        }
        let provision = IssuerTrustProvision::mdl_from_iaca_der(
            &anchors,
            self.snapshot.source,
            IssuerStatusSources {
                ocsp: None,
                crl: Some(self.certificate_status),
                ocsp_policy: OcspPolicy::default(),
                soft_fail: SoftFailMode::Strict,
            },
        )
        .map_err(|_| Reason::Certificate)?;
        provision
            .with_presentation(signed, |_, _, configuration| {
                configuration.at_signing_time(signed)
            })
            .map_err(|_| Reason::Certificate)?
            .map_err(|_| Reason::Certificate.into())
    }
}

impl<T: DeploymentStatusTransport> RequestIssuerPolicy for SsiMdlDeployment<'_, T> {
    fn scope(&self, _: &ResponseDocument<'_>) -> Result<IssuerCertificateScope, IssuerTrustError> {
        Ok(IssuerCertificateScope::MobileDrivingLicence)
    }
    fn configuration(
        &self,
        _: &ResponseDocument<'_>,
        signed: u64,
    ) -> Result<TrustConfig, IssuerTrustError> {
        // This is only the provisional path gate. The profile operation checks
        // current authoritative-source freshness after the actual receive clock.
        self.configuration_at(signed)
            .map_err(|_| IssuerTrustErrorReason::ConfigurationRejected.into())
    }
}

impl<T: DeploymentStatusTransport> MdlIssuerTrustProvider for SsiMdlDeployment<'_, T> {
    fn validate_issuer(
        &self,
        chain: &[Vec<u8>],
        signed: u64,
        now: u64,
        profile: ProfileKind,
    ) -> Result<ApprovedMdlIssuer, ProfileTrustErrorReason> {
        let _evaluation = self
            .enter_evaluation()
            .map_err(ProfileTrustErrorReason::from)?;
        self.resolve_qualification(chain, signed, now, profile)
            .map_err(Into::into)
    }
}

impl<T: DeploymentStatusTransport> SsiMdlDeployment<'_, T> {
    fn resolve_qualification(
        &self,
        presented: &[Vec<u8>],
        signed: u64,
        now: u64,
        profile: ProfileKind,
    ) -> Result<ApprovedMdlIssuer, DeploymentError> {
        self.snapshot.current(now)?;
        let path = mdoc_trust::resolve_ssi_issuer_path(
            presented,
            self.configuration_at(signed)?,
            signed,
            now,
            IssuerCertificateScope::MobileDrivingLicence,
            self.signatures,
            self.certificate_status,
        )
        .map_err(|error| Reason::IssuerPath(error.reason()))?;
        let (not_before_unix, not_after_unix) = path.signer_validity();
        let (iaca_not_before_unix, iaca_not_after_unix) = path.anchor_validity();
        let (public_key, context) = path
            .into_key_and_context()
            .map_err(|_| Reason::Certificate)?;
        if context.evaluated_at() != now
            || context.decision().evidence().source != Some(self.snapshot.source)
        {
            return Err(Reason::Source.into());
        }
        let anchor = context
            .decision()
            .chain()
            .and_then(|chain| chain.certs.last())
            .ok_or(Reason::Context)?;
        let requested = crate::validate_deployment::profile(profile);
        let mut selected = self.snapshot.message.issuers.iter().filter(|entry| {
            entry.profile.as_known() == Some(requested)
                && entry.iaca_certificate_der.as_ref() == anchor.der.as_slice()
        });
        let record = selected.next().ok_or(Reason::Qualification)?;
        if selected.next().is_some() {
            return Err(Reason::Qualification.into());
        }
        crate::validate_deployment::current(
            record.not_before,
            record.observed_at,
            record.valid_until,
            now,
        )?;
        let certificate = mdoc_trust::verify_mdl_issuer_certificate_profile(
            &context,
            if profile == ProfileKind::Edition2Draft {
                IsoEncodingProfile::Edition2Draft
            } else {
                IsoEncodingProfile::Iso2021
            },
        )
        .map_err(|_| Reason::Certificate)?;
        if certificate
            .signer()
            .country()
            .map_err(|_| Reason::Context)?
            != record.country.as_str()
        {
            return Err(Reason::Qualification.into());
        }
        let effective = (!record.jurisdiction.is_empty()).then(|| record.jurisdiction.as_str());
        let subject = MdlIssuerSubject::new(
            record.country.as_str(),
            certificate
                .signer()
                .certificate_jurisdiction()
                .map_err(|_| Reason::Context)?,
            effective,
        )
        .map_err(|_| Reason::Qualification)?;
        let authority =
            EvidenceWindow::new(record.not_before, record.observed_at, record.valid_until)
                .map_err(|_| Reason::Freshness)?;
        ApprovedMdlIssuer::new(
            ssi_mdoc::MdocCertificatePathValidation {
                public_key,
                not_before_unix,
                not_after_unix,
                iaca_not_before_unix,
                iaca_not_after_unix,
            },
            subject,
            authorization(record)?,
            authority,
        )
        .and_then(|value| value.retain_ssi_context(context))
        .map_err(|_| Reason::Context.into())
    }
}

fn authorization(
    record: &DeploymentIssuerQualification,
) -> Result<IssuerAuthorization, DeploymentError> {
    Ok(match record.profile.as_known() {
        Some(Profile::Iso2021 | Profile::Edition2Draft) => IssuerAuthorization::IsoDocumentSigner,
        Some(Profile::Aamva16) => IssuerAuthorization::Aamva1_6,
        Some(Profile::UsRealId) => IssuerAuthorization::UsRealIdIssuer,
        Some(Profile::UsRealIdFederalWaiver) => IssuerAuthorization::UsRealId {
            basis: FederalAcceptanceBasis::TsaWaiver,
        },
        Some(Profile::European2026) => IssuerAuthorization::European {
            attestation: match record.european_attestation.as_known() {
                Some(Attestation::Qualified) => EuropeanAttestationKind::Qualified,
                Some(Attestation::PublicSectorAuthenticSource) => {
                    EuropeanAttestationKind::PublicSectorAuthenticSource
                }
                _ => return Err(Reason::Configuration.into()),
            },
            acceptance: match record.european_recognition.as_known() {
                Some(Recognition::NationalAcceptance) => {
                    EuropeanAcceptanceBasis::NationalAcceptance
                }
                Some(Recognition::ApplicableMutualRecognition) => {
                    EuropeanAcceptanceBasis::ApplicableMutualRecognition
                }
                _ => return Err(Reason::Configuration.into()),
            },
        },
        _ => return Err(Reason::Qualification.into()),
    })
}
