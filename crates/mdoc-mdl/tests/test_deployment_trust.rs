// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual SSI path, source qualification and administrative-state regressions.

#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "support/create_deployment.rs"]
mod deployment;
#[path = "support/create_profile.rs"]
mod fixture;
mod support;

use buffa::{EnumValue, Message};
use deployment::{NOW, SOURCE, TestError, Transport, assess, credential, snapshot};
use mdoc_mdl::{
    DeploymentErrorReason, IssuerAuthorization, ProfileErrorReason, ProfileKind, ProfilePurpose,
    ProfileTrustErrorReason, TrustedDeploymentSnapshot,
};
use rmdoc_proto::v1::{DeploymentCredentialState as State, DeploymentProfile as Profile};

#[test]
fn actual_ssi_path_and_registry_authority_are_both_required() -> Result<(), TestError> {
    let bytes = credential(&[])?;
    for (profile, kind, expected) in [
        (
            Profile::Iso2021,
            ProfileKind::Iso2021,
            IssuerAuthorization::IsoDocumentSigner,
        ),
        (
            Profile::Edition2Draft,
            ProfileKind::Edition2Draft,
            IssuerAuthorization::IsoDocumentSigner,
        ),
        (
            Profile::Aamva16,
            ProfileKind::Aamva1_6,
            IssuerAuthorization::Aamva1_6,
        ),
        (
            Profile::UsRealId,
            ProfileKind::UsRealId,
            IssuerAuthorization::UsRealIdIssuer,
        ),
        (
            Profile::UsRealIdFederalWaiver,
            ProfileKind::UsRealIdFederalWaiver,
            IssuerAuthorization::UsRealId {
                basis: mdoc_mdl::FederalAcceptanceBasis::TsaWaiver,
            },
        ),
    ] {
        let transport = Transport::default();
        let result = assess(
            bytes.as_bytes(),
            snapshot(bytes.as_bytes(), profile)?,
            kind,
            ProfilePurpose::Identification,
            &transport,
        )?;
        assert_eq!(result.map(|value| value.0), Ok(expected));
        assert_eq!(transport.calls.get(), 0);
    }
    let message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    assert_eq!(
        assess(
            bytes.as_bytes(),
            message,
            ProfileKind::UsRealId,
            ProfilePurpose::Identification,
            &Transport::default()
        )?,
        Err(ProfileErrorReason::Trust(
            ProfileTrustErrorReason::Untrusted
        ))
    );
    Ok(())
}

#[test]
fn a_good_certificate_does_not_establish_administrative_status() -> Result<(), TestError> {
    let bytes = credential(&[])?;
    for (state, expected) in [
        (State::Revoked, ProfileErrorReason::CredentialRevoked),
        (State::Suspended, ProfileErrorReason::CredentialSuspended),
        (
            State::Unknown,
            ProfileErrorReason::Trust(ProfileTrustErrorReason::Unavailable),
        ),
    ] {
        let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
        message
            .administrative_status
            .get_mut(0)
            .ok_or(TestError::Missing)?
            .state = state.into();
        assert_eq!(
            assess(
                bytes.as_bytes(),
                message,
                ProfileKind::Iso2021,
                ProfilePurpose::Identification,
                &Transport::default()
            )?,
            Err(expected)
        );
    }
    for absent in [false, true] {
        let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
        if absent {
            message.administrative_status.clear();
        } else {
            message
                .administrative_status
                .get_mut(0)
                .ok_or(TestError::Missing)?
                .issuer_auth_payload_sha256 = vec![9; 32].into();
        }
        assert_eq!(
            assess(
                bytes.as_bytes(),
                message,
                ProfileKind::Iso2021,
                ProfilePurpose::Identification,
                &Transport::default()
            )?,
            Err(ProfileErrorReason::Trust(
                ProfileTrustErrorReason::Unavailable
            ))
        );
    }
    Ok(())
}

#[test]
fn foreign_anchors_wrong_subjects_and_expired_sources_do_not_qualify() -> Result<(), TestError> {
    let bytes = credential(&[])?;
    for case in 0..5 {
        let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
        let expected = match case {
            0 => {
                message
                    .issuers
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .iaca_certificate_der =
                    include_bytes!("../../../vectors/issuer-trust/foreign-root.der")
                        .to_vec()
                        .into();
                ProfileTrustErrorReason::Untrusted
            }
            1 => {
                message
                    .issuers
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .country = "CA".to_owned().into();
                ProfileTrustErrorReason::Untrusted
            }
            2 => {
                message
                    .issuers
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .jurisdiction = "US-NY".to_owned().into();
                ProfileTrustErrorReason::Contract
            }
            3 => {
                message.observed_at = NOW + 1;
                ProfileTrustErrorReason::Contract
            }
            _ => {
                message.observed_at = NOW - 1;
                message.valid_until = NOW;
                ProfileTrustErrorReason::Contract
            }
        };
        let result = assess(
            bytes.as_bytes(),
            message,
            ProfileKind::Iso2021,
            ProfilePurpose::Identification,
            &Transport::default(),
        )?;
        if case == 2 {
            assert_eq!(result, Err(ProfileErrorReason::IssuerJurisdictionMismatch));
        } else {
            assert_eq!(result, Err(ProfileErrorReason::Trust(expected)));
        }
    }
    Ok(())
}

#[test]
fn provisioning_is_bounded_generated_and_source_specific() -> Result<(), TestError> {
    let bytes = credential(&[])?;
    let message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    let encoded = message.encode_to_vec();
    assert!(TrustedDeploymentSnapshot::decode_from_trusted_source(&encoded, SOURCE).is_ok());
    let mut unknown = encoded.clone();
    unknown.extend_from_slice(&[0xf8, 0x7f, 1]);
    assert_eq!(
        TrustedDeploymentSnapshot::decode_from_trusted_source(&unknown, SOURCE)
            .err()
            .map(|e| e.reason()),
        Some(DeploymentErrorReason::Configuration)
    );
    for case in 0..5 {
        let mut message = message.clone();
        let expected = match case {
            0 => {
                message.source_id = vec![9; 32].into();
                DeploymentErrorReason::Source
            }
            1 => {
                message.snapshot_id = vec![9; 32].into();
                DeploymentErrorReason::Source
            }
            2 => {
                message
                    .issuers
                    .get_mut(0)
                    .ok_or(TestError::Missing)?
                    .profile = EnumValue::from(9999);
                DeploymentErrorReason::Configuration
            }
            3 => {
                let row = message.issuers[0].clone();
                message.issuers.push(row);
                DeploymentErrorReason::Qualification
            }
            _ => {
                message.status_max_age_seconds = 0;
                DeploymentErrorReason::Configuration
            }
        };
        assert_eq!(
            TrustedDeploymentSnapshot::from_trusted_source(message, SOURCE)
                .err()
                .map(|e| e.reason()),
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn qualifications_expire_independently_of_a_refreshed_source_bundle() -> Result<(), TestError> {
    let bytes = credential(&[])?;
    for future in [false, true] {
        let mut message = snapshot(bytes.as_bytes(), Profile::UsRealId)?;
        let row = message.issuers.get_mut(0).ok_or(TestError::Missing)?;
        if future {
            row.not_before = NOW + 1;
        } else {
            row.valid_until = NOW;
            row.observed_at = NOW - 1;
        }
        assert_eq!(
            assess(
                bytes.as_bytes(),
                message,
                ProfileKind::UsRealId,
                ProfilePurpose::Identification,
                &Transport::default()
            )?,
            Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract))
        );
    }
    Ok(())
}

#[test]
fn all_configured_nist_issuer_suites_and_european_authority_bases_are_verified()
-> Result<(), TestError> {
    use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider, Sign1Suite};
    use rmdoc_proto::v1::{
        DeploymentEuropeanAttestation as Attestation, DeploymentEuropeanRecognition as Recognition,
    };
    for (suite, us, mt) in [
        (
            Sign1Suite::Es256P256,
            include_bytes!("../../../vectors/issuer-trust/deployment-leaf-p256.der").as_slice(),
            include_bytes!("../../../vectors/issuer-trust/mt-leaf-p256.der").as_slice(),
        ),
        (
            Sign1Suite::Es384P384,
            include_bytes!("../../../vectors/issuer-trust/deployment-leaf-p384.der").as_slice(),
            include_bytes!("../../../vectors/issuer-trust/mt-leaf-p384.der").as_slice(),
        ),
        (
            Sign1Suite::Es512P521,
            include_bytes!("../../../vectors/issuer-trust/deployment-leaf-p521.der").as_slice(),
            include_bytes!("../../../vectors/issuer-trust/mt-leaf-p521.der").as_slice(),
        ),
    ] {
        let bytes = deployment::credential_with_certificate(&[], us, suite)?;
        let mut message = snapshot(bytes.as_bytes(), Profile::UsRealId)?;
        message
            .administrative_status
            .get_mut(0)
            .ok_or(TestError::Missing)?
            .issuer_certificate_sha256 = ReallyMeCrypto
            .digest(DigestAlgorithm::Sha256, us)?
            .as_bytes()
            .to_vec()
            .into();
        assert!(
            assess(
                bytes.as_bytes(),
                message,
                ProfileKind::UsRealId,
                ProfilePurpose::Identification,
                &Transport::default()
            )?
            .is_ok()
        );
        let bytes = deployment::credential_with_certificate(&[], mt, suite)?;
        for attestation in [
            Attestation::Qualified,
            Attestation::PublicSectorAuthenticSource,
        ] {
            for recognition in [
                Recognition::NationalAcceptance,
                Recognition::ApplicableMutualRecognition,
            ] {
                // Construct valid generated policy before adopting it as trusted input.
                let root = include_bytes!("../../../vectors/issuer-trust/mt-root.der");
                let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
                let row = message.issuers.get_mut(0).ok_or(TestError::Missing)?;
                row.profile = Profile::European2026.into();
                row.country = "MT".to_owned().into();
                row.jurisdiction = "MT-60".to_owned().into();
                row.iaca_certificate_der = root.to_vec().into();
                row.european_attestation = attestation.into();
                row.european_recognition = recognition.into();
                let record = message
                    .administrative_status
                    .get_mut(0)
                    .ok_or(TestError::Missing)?;
                record.issuer_certificate_sha256 = ReallyMeCrypto
                    .digest(DigestAlgorithm::Sha256, mt)?
                    .as_bytes()
                    .to_vec()
                    .into();
                record.iaca_certificate_sha256 = ReallyMeCrypto
                    .digest(DigestAlgorithm::Sha256, root)?
                    .as_bytes()
                    .to_vec()
                    .into();
                assert!(
                    assess(
                        bytes.as_bytes(),
                        message,
                        ProfileKind::European2026,
                        ProfilePurpose::Identification,
                        &Transport::default()
                    )?
                    .is_ok()
                );
            }
        }
    }
    Ok(())
}

struct AdministrativeSource {
    message: rmdoc_proto::v1::DeploymentTrustSnapshot,
}
impl mdoc_mdl::DeploymentStatusTransport for AdministrativeSource {
    fn observe_administration(
        &self,
        _: &mdoc_mdl::AuthenticatedMdlClaims<'_>,
        _: u64,
    ) -> Result<Option<TrustedDeploymentSnapshot>, mdoc_mdl::DeploymentError> {
        TrustedDeploymentSnapshot::from_trusted_source(
            self.message.clone(),
            ssi_trust::TrustSourceEvidence {
                source_id: [7; 32],
                snapshot_id: [8; 32],
            },
        )
        .map(Some)
    }
    fn retrieve(
        &self,
        _: &rmdoc_proto::v1::DeploymentStatusEndpoint,
        _: u64,
    ) -> Result<mdoc_mdl::DeploymentStatusCwt, mdoc_mdl::DeploymentError> {
        Err(DeploymentErrorReason::Unavailable.into())
    }
}
#[test]
fn only_a_current_affirmative_update_can_lift_known_suspension() -> Result<(), TestError> {
    let bytes = credential(&[])?;
    for case in 0..7 {
        let mut base = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
        base.administrative_source_id = vec![7; 32].into();
        let old = base
            .administrative_status
            .get_mut(0)
            .ok_or(TestError::Missing)?;
        old.state = State::Suspended.into();
        old.observed_at = NOW - 1;
        if case == 6 {
            old.state = State::Active.into();
            old.observed_at = NOW - 60;
        }
        let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
        message.source_id = vec![7; 32].into();
        message.snapshot_id = vec![8; 32].into();
        let row = message
            .administrative_status
            .get_mut(0)
            .ok_or(TestError::Missing)?;
        match case {
            1 => row.observed_at = NOW + 1,
            2 => {
                row.observed_at = NOW - 1;
                row.valid_until = NOW;
            }
            3 => row.state = State::Unknown.into(),
            4 => row.state = State::Suspended.into(),
            5 => row.state = State::Revoked.into(),
            _ => {}
        }
        let source = AdministrativeSource { message };
        let result = assess(
            bytes.as_bytes(),
            base,
            ProfileKind::Iso2021,
            ProfilePurpose::Identification,
            &source,
        )?;
        if case == 0 || case == 6 {
            assert!(result.is_ok());
        } else {
            assert_eq!(
                result,
                Err(if case == 5 {
                    ProfileErrorReason::CredentialRevoked
                } else {
                    ProfileErrorReason::CredentialSuspended
                })
            );
        }
    }
    Ok(())
}
#[test]
fn maximum_admin_observation_age_is_independent_of_its_applicability_window()
-> Result<(), TestError> {
    let bytes = credential(&[])?;
    let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    message
        .administrative_status
        .get_mut(0)
        .ok_or(TestError::Missing)?
        .observed_at = NOW - 60;
    assert_eq!(
        assess(
            bytes.as_bytes(),
            message,
            ProfileKind::Iso2021,
            ProfilePurpose::Identification,
            &Transport::default()
        )?,
        Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract))
    );
    Ok(())
}

#[test]
fn provisioning_byte_and_collection_limits_reject_before_trust_io() -> Result<(), TestError> {
    let too_large = zeroize::Zeroizing::new(vec![0; 4_194_305]);
    assert_eq!(
        TrustedDeploymentSnapshot::decode_from_trusted_source(&too_large, SOURCE)
            .err()
            .map(|error| error.reason()),
        Some(DeploymentErrorReason::Configuration)
    );
    let bytes = credential(&[])?;
    let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    let row = message.issuers[0].clone();
    for _ in 0..64 {
        message.issuers.push(row.clone());
    }
    assert_eq!(
        TrustedDeploymentSnapshot::from_trusted_source(message, SOURCE)
            .err()
            .map(|error| error.reason()),
        Some(DeploymentErrorReason::Resource)
    );
    Ok(())
}

#[test]
fn issuer_certificate_revocation_and_suspension_remain_distinct_typed_failures()
-> Result<(), TestError> {
    use mdoc_mdl::{MdlIssuerTrustProvider, SsiMdlDeployment};
    use ssi_revocation::StatusCheckError;
    let bytes = credential(&[])?;
    let source = TrustedDeploymentSnapshot::from_trusted_source(
        snapshot(bytes.as_bytes(), Profile::Iso2021)?,
        SOURCE,
    )?;
    let transport = Transport::default();
    for (status, expected) in [
        (StatusCheckError::Revoked, ProfileTrustErrorReason::Revoked),
        (
            StatusCheckError::Suspended,
            ProfileTrustErrorReason::Suspended,
        ),
        (
            StatusCheckError::Unavailable,
            ProfileTrustErrorReason::Unavailable,
        ),
    ] {
        let certificates = certificate::Status::new(Some(status));
        let deployment = SsiMdlDeployment::new(
            &source,
            &deployment::TRANSACTION,
            &transport,
            &mdoc_trust::SsiCertificateSignatures,
            &certificates,
        )?;
        assert_eq!(
            deployment
                .validate_issuer(
                    &[deployment::LEAF.to_vec()],
                    deployment::SIGNED,
                    NOW,
                    ProfileKind::Iso2021
                )
                .err(),
            Some(expected)
        );
    }
    Ok(())
}

struct ReentrantAdministration<'a> {
    provider: std::cell::Cell<Option<&'a dyn mdoc_mdl::MdlCredentialStatusProvider>>,
    calls: std::cell::Cell<u32>,
}
impl mdoc_mdl::DeploymentStatusTransport for ReentrantAdministration<'_> {
    fn observe_administration(
        &self,
        claims: &mdoc_mdl::AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<Option<TrustedDeploymentSnapshot>, mdoc_mdl::DeploymentError> {
        self.calls.set(self.calls.get() + 1);
        let provider = self.provider.get().ok_or(DeploymentErrorReason::Context)?;
        assert_eq!(
            provider.credential_status(claims, now).err(),
            Some(ProfileTrustErrorReason::Contract)
        );
        Err(DeploymentErrorReason::Unavailable.into())
    }
    fn retrieve(
        &self,
        _: &rmdoc_proto::v1::DeploymentStatusEndpoint,
        _: u64,
    ) -> Result<mdoc_mdl::DeploymentStatusCwt, mdoc_mdl::DeploymentError> {
        Err(DeploymentErrorReason::Unavailable.into())
    }
}
#[test]
fn reentrant_source_calls_fail_without_recursive_retrieval_or_poisoning_the_provider()
-> Result<(), TestError> {
    let bytes = credential(&[])?;
    let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    message.administrative_status.clear();
    message.administrative_source_id = vec![7; 32].into();
    let snapshot = TrustedDeploymentSnapshot::from_trusted_source(message, SOURCE)?;
    let service = ReentrantAdministration {
        provider: std::cell::Cell::new(None),
        calls: std::cell::Cell::new(0),
    };
    let certificates = certificate::Status::new(None);
    let deployment = mdoc_mdl::SsiMdlDeployment::new(
        &snapshot,
        &deployment::TRANSACTION,
        &service,
        &mdoc_trust::SsiCertificateSignatures,
        &certificates,
    )?;
    service.provider.set(Some(&deployment));
    let response = mdoc_core::UnverifiedDeviceResponse::parse::<65536>(
        bytes.as_bytes(),
        mdoc_core::IsoEncodingProfile::Iso2021,
    )?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = mdoc_mdl::MdlDocument::parse(&document).map_err(support::TestError::from)?;
    let input =
        mdoc_verifier::prepare_ssi_issuer_input(&document).map_err(support::TestError::from)?;
    let policy = fixture::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
    for _ in 0..2 {
        assert_eq!(
            mdoc_mdl::verify_mdl_profile(
                &mdl,
                &input,
                &policy,
                &[mdoc_crypto::Sign1Suite::Es256P256],
                &mdoc_mdl::UtcMdlPolicyClock::new(NOW),
                &deployment,
                &deployment,
                &deployment
            )
            .err()
            .map(|error| error.reason()),
            Some(ProfileErrorReason::Trust(
                ProfileTrustErrorReason::Unavailable
            ))
        );
    }
    service.provider.set(None);
    assert_eq!(service.calls.get(), 2);
    Ok(())
}

struct ReentrantCertificates<'a> {
    provider: std::cell::Cell<Option<&'a dyn mdoc_mdl::MdlIssuerTrustProvider>>,
    calls: std::cell::Cell<u32>,
}
impl ssi_revocation::StatusChecker for ReentrantCertificates<'_> {
    fn check(
        &self,
        _: &ssi_x509::X509Certificate,
        now: u64,
    ) -> Result<(), ssi_revocation::StatusCheckError> {
        self.calls.set(self.calls.get() + 1);
        let provider = self
            .provider
            .get()
            .ok_or(ssi_revocation::StatusCheckError::Unavailable)?;
        assert_eq!(
            provider
                .validate_issuer(
                    &[deployment::LEAF.to_vec()],
                    deployment::SIGNED,
                    now,
                    ProfileKind::Iso2021
                )
                .err(),
            Some(ProfileTrustErrorReason::Contract)
        );
        Ok(())
    }
}
#[test]
fn certificate_service_reentry_is_bounded_and_the_scope_is_released_after_success()
-> Result<(), TestError> {
    use mdoc_mdl::MdlIssuerTrustProvider;
    let bytes = credential(&[])?;
    let snapshot = TrustedDeploymentSnapshot::from_trusted_source(
        snapshot(bytes.as_bytes(), Profile::Iso2021)?,
        SOURCE,
    )?;
    let transport = Transport::default();
    let certificates = ReentrantCertificates {
        provider: std::cell::Cell::new(None),
        calls: std::cell::Cell::new(0),
    };
    let deployment = mdoc_mdl::SsiMdlDeployment::new(
        &snapshot,
        &deployment::TRANSACTION,
        &transport,
        &mdoc_trust::SsiCertificateSignatures,
        &certificates,
    )?;
    certificates.provider.set(Some(&deployment));
    for _ in 0..2 {
        assert!(
            deployment
                .validate_issuer(
                    &[deployment::LEAF.to_vec()],
                    deployment::SIGNED,
                    NOW,
                    ProfileKind::Iso2021
                )
                .is_ok()
        );
    }
    certificates.provider.set(None);
    assert_eq!(certificates.calls.get(), 2);
    Ok(())
}

#[test]
fn digest_values_keep_the_full_hash_domain_while_control_identifiers_require_presence()
-> Result<(), TestError> {
    let bytes = credential(&[])?;
    let mut message = snapshot(bytes.as_bytes(), Profile::Iso2021)?;
    let row = message
        .administrative_status
        .get_mut(0)
        .ok_or(TestError::Missing)?;
    row.issuer_auth_payload_sha256 = vec![0; 32].into();
    row.issuer_certificate_sha256 = vec![0; 32].into();
    row.iaca_certificate_sha256 = vec![0; 32].into();
    assert!(TrustedDeploymentSnapshot::from_trusted_source(message.clone(), SOURCE).is_ok());
    assert_eq!(
        assess(
            bytes.as_bytes(),
            message.clone(),
            ProfileKind::Iso2021,
            ProfilePurpose::Identification,
            &Transport::default()
        )?,
        Err(ProfileErrorReason::Trust(
            ProfileTrustErrorReason::Unavailable
        ))
    );
    message.administrative_source_id = vec![0; 32].into();
    assert_eq!(
        TrustedDeploymentSnapshot::from_trusted_source(message, SOURCE)
            .err()
            .map(|error| error.reason()),
        Some(DeploymentErrorReason::Source)
    );
    Ok(())
}
