// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Explicit issuer suites reach shared ISO/AAMVA/REAL ID policy evaluation.
#[path = "support/create_profile.rs"]
mod fixture;
mod support;

use codec_cbor::general::ValueRef;
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_crypto::Sign1Suite;
use mdoc_mdl::{
    AgeConclusion, ApprovedMdlIssuer, EuropeanAcceptanceBasis, EuropeanAttestationKind,
    EvidenceWindow, FederalAcceptanceBasis, IssuerAuthorization, MdlDocument, MdlIssuerSubject,
    MdlIssuerTrustProvider, NoDrivingConstraintRules, ProfileErrorReason, ProfileKind,
    ProfilePurpose, ProfileTrustErrorReason, UtcMdlPolicyClock, verify_mdl_profile,
};
use mdoc_verifier::{VerificationErrorReason, prepare_ssi_issuer_input};
use ssi_mdoc::MdocCertificatePathValidation;
use std::cell::Cell;
use support::TestError;

// This mock supplies trusted subject/programme scope; SSI binds the actual certificate
// and signer key. Complete PKIX/profile/status tests remain in mdoc-trust.
struct Trust<'a> {
    certificate: &'a [u8],
    anchor: &'a [u8],
    country: &'a str,
    wrong_key: bool,
    calls: Cell<u32>,
}
impl MdlIssuerTrustProvider for Trust<'_> {
    fn validate_issuer(
        &self,
        chain: &[Vec<u8>],
        signed: u64,
        now: u64,
        _: ProfileKind,
    ) -> Result<ApprovedMdlIssuer, ProfileTrustErrorReason> {
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(ProfileTrustErrorReason::Contract)?,
        );
        if chain.len() != 1
            || chain.first().map(Vec::as_slice) != Some(self.certificate)
            || signed != 1_700_000_000
            || now != fixture::NOW
        {
            return Err(ProfileTrustErrorReason::Contract);
        }
        let leaf = ssi_x509::parse_cert_der(self.certificate)
            .map_err(|_| ProfileTrustErrorReason::Contract)?;
        let root =
            ssi_x509::parse_cert_der(self.anchor).map_err(|_| ProfileTrustErrorReason::Contract)?;
        let info = ssi_x509::parse_subject_public_key_info_der(&leaf.spki_der)
            .map_err(|_| ProfileTrustErrorReason::Contract)?;
        let mut public = info.public_key.into_zeroizing();
        if self.wrong_key {
            *public.last_mut().ok_or(ProfileTrustErrorReason::Contract)? ^= 1;
        }
        let path = MdocCertificatePathValidation {
            public_key: public,
            not_before_unix: u64::try_from(leaf.not_before.unix_timestamp())
                .map_err(|_| ProfileTrustErrorReason::Contract)?,
            not_after_unix: u64::try_from(leaf.not_after.unix_timestamp())
                .map_err(|_| ProfileTrustErrorReason::Contract)?,
            iaca_not_before_unix: u64::try_from(root.not_before.unix_timestamp())
                .map_err(|_| ProfileTrustErrorReason::Contract)?,
            iaca_not_after_unix: u64::try_from(root.not_after.unix_timestamp())
                .map_err(|_| ProfileTrustErrorReason::Contract)?,
        };
        ApprovedMdlIssuer::new(
            path,
            MdlIssuerSubject::new(
                self.country,
                (self.country == "US").then_some("US-CA"),
                (self.country == "US").then_some("US-CA"),
            )
            .map_err(|_| ProfileTrustErrorReason::Contract)?,
            if self.country == "US" {
                IssuerAuthorization::UsRealId {
                    basis: FederalAcceptanceBasis::TsaWaiver,
                }
            } else {
                IssuerAuthorization::European {
                    attestation: EuropeanAttestationKind::Qualified,
                    acceptance: EuropeanAcceptanceBasis::NationalAcceptance,
                }
            },
            EvidenceWindow::new(fixture::NOW - 1, fixture::NOW, fixture::NOW + 3600)
                .map_err(|_| ProfileTrustErrorReason::Contract)?,
        )
        .map_err(|_| ProfileTrustErrorReason::Contract)
    }
}

#[test]
fn nist_issuer_suites_share_iso_aamva_and_real_id_policy_checks() -> Result<(), TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let fields = [
        (
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "expiry_date",
            ValueRef::Tag(1004, &expiry),
        ),
        (
            mdoc_mdl::ISO_MDL_NAMESPACE,
            "age_over_21",
            ValueRef::Bool(true),
        ),
        (
            mdoc_mdl::AAMVA_NAMESPACE,
            "DHS_compliance",
            ValueRef::Text("F"),
        ),
    ];
    for (suite, certificate, country) in [
        (
            Sign1Suite::Es256P256,
            include_bytes!("../../../vectors/issuer-trust/leaf.der").as_slice(),
            "US",
        ),
        (
            Sign1Suite::Es384P384,
            include_bytes!("../../../vectors/issuer-trust/leaf-p384.der").as_slice(),
            "US",
        ),
        (
            Sign1Suite::Es512P521,
            include_bytes!("../../../vectors/issuer-trust/leaf-p521.der").as_slice(),
            "US",
        ),
        (
            Sign1Suite::Es256P256,
            include_bytes!("../../../vectors/issuer-trust/mt-leaf-p256.der").as_slice(),
            "MT",
        ),
        (
            Sign1Suite::Es384P384,
            include_bytes!("../../../vectors/issuer-trust/mt-leaf-p384.der").as_slice(),
            "MT",
        ),
        (
            Sign1Suite::Es512P521,
            include_bytes!("../../../vectors/issuer-trust/mt-leaf-p521.der").as_slice(),
            "MT",
        ),
    ] {
        let anchor: &[u8] = if country == "US" {
            include_bytes!("../../../vectors/issuer-trust/profile-root.der")
        } else {
            include_bytes!("../../../vectors/issuer-trust/mt-root.der")
        };
        let encoded = fixture::signed_response_for_issuer_suite(
            &fields,
            "2023-11-15T00:13:20Z",
            false,
            certificate,
            suite,
        )?;
        for kind in [
            ProfileKind::Iso2021,
            ProfileKind::Edition2Draft,
            ProfileKind::Aamva1_6,
            ProfileKind::UsRealId,
            ProfileKind::UsRealIdFederalWaiver,
            ProfileKind::European2026,
        ] {
            if (country == "MT") != (kind == ProfileKind::European2026) {
                continue;
            }
            let encoding = if kind == ProfileKind::Edition2Draft {
                IsoEncodingProfile::Edition2Draft
            } else {
                IsoEncodingProfile::Iso2021
            };
            let response = UnverifiedDeviceResponse::parse::<65536>(encoded.as_bytes(), encoding)?;
            let document = response.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&document)?;
            let input = prepare_ssi_issuer_input(&document)?;
            let policy = fixture::policy(kind, ProfilePurpose::AgeAtLeast { threshold: 21 });
            let trust = Trust {
                certificate,
                anchor,
                country,
                wrong_key: false,
                calls: Cell::new(0),
            };
            let receipt = verify_mdl_profile(
                &mdl,
                &input,
                &policy,
                &[suite],
                &UtcMdlPolicyClock::new(fixture::NOW),
                &trust,
                &fixture::Status::Good,
                &NoDrivingConstraintRules,
            )?;
            assert_eq!(
                receipt.age_conclusion(),
                Some(AgeConclusion::AtLeastRequested)
            );
            assert!(core::ptr::eq(receipt.claims().mdl(), &mdl));
            assert_eq!(trust.calls.get(), 1);
            let error = verify_mdl_profile(
                &mdl,
                &input,
                &policy,
                &[suite],
                &UtcMdlPolicyClock::new(fixture::NOW),
                &trust,
                &fixture::Status::Revoked,
                &NoDrivingConstraintRules,
            )
            .err()
            .ok_or(TestError::Missing)?;
            assert_eq!(error.reason(), ProfileErrorReason::CredentialRevoked);
            let wrong = Trust {
                certificate,
                anchor,
                country,
                wrong_key: true,
                calls: Cell::new(0),
            };
            let error = verify_mdl_profile(
                &mdl,
                &input,
                &policy,
                &[suite],
                &UtcMdlPolicyClock::new(fixture::NOW),
                &wrong,
                &fixture::Status::Good,
                &NoDrivingConstraintRules,
            )
            .err()
            .ok_or(TestError::Missing)?;
            assert_eq!(
                error.reason(),
                ProfileErrorReason::Authentication(
                    VerificationErrorReason::IssuerAuthenticationFailed.into()
                )
            );
            let denied = Trust {
                certificate,
                anchor,
                country,
                wrong_key: false,
                calls: Cell::new(0),
            };
            let error = verify_mdl_profile(
                &mdl,
                &input,
                &policy,
                &[],
                &UtcMdlPolicyClock::new(fixture::NOW),
                &denied,
                &fixture::Status::Good,
                &NoDrivingConstraintRules,
            )
            .err()
            .ok_or(TestError::Missing)?;
            assert_eq!(
                error.reason(),
                ProfileErrorReason::Authentication(
                    VerificationErrorReason::IssuerSignaturePolicyRejected.into()
                )
            );
            assert_eq!(denied.calls.get(), 0);
        }
    }
    Ok(())
}
