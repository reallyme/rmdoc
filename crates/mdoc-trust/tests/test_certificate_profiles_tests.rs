// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Combined fields must retain one actual path, edition and issuing-CA policy.
mod support;
use mdoc_core::IsoEncodingProfile;
use mdoc_trust::{
    CertificateDetailsErrorReason as Details, CertificateProfileError,
    CertificateProfileErrorReason as Reason, IssuerCertificateScope, IssuerTrustError,
    MdlIssuerCertificateProfile, ReaderCaServiceContext, ReaderCaServiceErrorReason,
    ReaderCaServiceProvider, ReaderCertificateProfile, ReaderCredentialError,
    ReaderIssuingAuthorityKind, ReaderOcspRequirement, ResolvedReaderCredential,
    SsiCertificateSignatures, SsiIssuerTrustContext, resolve_ssi_issuer_path,
    resolve_ssi_reader_credential, verify_mdl_issuer_certificate_profile,
    verify_reader_certificate_profile,
};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier};
use thiserror::Error;
use zeroize::Zeroizing;

const NOW: u64 = 1_700_000_200;
const ROOT: &[u8] = include_bytes!("../../../vectors/iaca-profile/good-root.der");
const LEAF: &[u8] = include_bytes!("../../../vectors/iaca-profile/profile-signer.der");
const DETAIL_ROOT: &[u8] = include_bytes!("../../../vectors/certificate-details/iaca-syntax.der");

static_assertions::assert_impl_all!(MdlIssuerCertificateProfile<'static>: zeroize::ZeroizeOnDrop, Send, Sync);
static_assertions::assert_not_impl_any!(MdlIssuerCertificateProfile<'static>: Clone, Copy, core::fmt::Display);
static_assertions::assert_impl_all!(ReaderCertificateProfile<'static>: zeroize::ZeroizeOnDrop, Send, Sync);
static_assertions::assert_not_impl_any!(ReaderCertificateProfile<'static>: Clone, Copy, core::fmt::Display);

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic certificate setup failed")]
    Setup(#[from] support::TestError),
    #[error("synthetic issuer path failed")]
    Trust(#[from] IssuerTrustError),
    #[error("synthetic reader credential failed")]
    Reader(#[from] ReaderCredentialError),
    #[error("synthetic certificate profile failed")]
    Profile(#[from] CertificateProfileError),
    #[error("synthetic fixture unavailable")]
    Missing,
}

fn issuer(root: &[u8], leaf: &[u8]) -> Result<SsiIssuerTrustContext, TestError> {
    let mut config = support::configuration(root, NOW)?;
    config.policy.require_positive_leaf_serial = true;
    let presented = Zeroizing::new(vec![leaf.to_vec()]);
    Ok(resolve_ssi_issuer_path(
        &presented,
        config,
        NOW,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?
    .into_key_and_context()?
    .1)
}

fn reader(root: &[u8], leaf: &[u8]) -> Result<ResolvedReaderCredential, TestError> {
    let mut config = support::configuration(root, NOW)?;
    config.policy.require_positive_leaf_serial = true;
    config.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
        ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(TestError::Missing)?,
    )];
    let presented = Zeroizing::new(vec![leaf.to_vec()]);
    Ok(resolve_ssi_reader_credential(
        &presented,
        config,
        NOW,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?)
}

struct Services<'a> {
    root: &'a [u8],
    leaf: &'a [u8],
    authority: ReaderIssuingAuthorityKind,
    endpoint: Option<&'a str>,
}
impl Services<'_> {
    fn check(&self, context: ReaderCaServiceContext<'_>) -> Result<(), ReaderCaServiceErrorReason> {
        if context.reader_certificate().der != self.leaf
            || context.issuing_ca().der != self.root
            || context.evaluated_at() != NOW
        {
            return Err(ReaderCaServiceErrorReason::Rejected);
        }
        Ok(())
    }
}
impl ReaderCaServiceProvider for Services<'_> {
    fn issuing_authority_kind(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderIssuingAuthorityKind, ReaderCaServiceErrorReason> {
        self.check(context)?;
        Ok(self.authority)
    }
    fn ocsp_requirement(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason> {
        self.check(context)?;
        Ok(self
            .endpoint
            .map_or(ReaderOcspRequirement::NotOffered, |endpoint| {
                ReaderOcspRequirement::Offered { endpoint }
            }))
    }
}

#[test]
fn issuer_profile_checks_both_certificates_from_the_actual_owner() -> Result<(), TestError> {
    let context = issuer(ROOT, LEAF)?;
    for edition in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let profile = verify_mdl_issuer_certificate_profile(&context, edition)?;
        assert!(core::ptr::eq(profile.signer().context(), &context));
        assert!(core::ptr::eq(profile.iaca().context(), &context));
        assert_eq!(profile.iaca().profile(), edition);
        assert_eq!(profile.iaca().certificate().der, ROOT);
        assert_eq!(profile.signer().certificate().der, LEAF);
        assert_eq!(
            profile.signer_projections().der().as_ptr(),
            profile.signer().certificate().der.as_ptr()
        );
        assert_eq!(
            format!("{profile:?}"),
            "MdlIssuerCertificateProfile(REDACTED)"
        );
    }
    Ok(())
}

#[test]
fn aggregate_preserves_the_iaca_edition_specific_crl_rule() -> Result<(), TestError> {
    let root = include_bytes!("../../../vectors/iaca-profile/no-crl-root.der");
    let leaf = include_bytes!("../../../vectors/iaca-profile/profile-signer.der");
    let context = issuer(root, leaf)?;
    assert_eq!(
        verify_mdl_issuer_certificate_profile(&context, IsoEncodingProfile::Iso2021)
            .err()
            .map(CertificateProfileError::reason),
        Some(Reason::Iaca(mdoc_trust::IacaProfileErrorReason::Details(
            Details::CrlExtension
        )))
    );
    let profile =
        verify_mdl_issuer_certificate_profile(&context, IsoEncodingProfile::Edition2Draft)?;
    assert!(
        profile
            .iaca()
            .projections()
            .crl_distribution_points()
            .is_none()
    );
    Ok(())
}

#[test]
fn valid_common_name_cannot_hide_an_invalid_signer_name() -> Result<(), TestError> {
    for (leaf, expected) in [
        (
            include_bytes!("../../../vectors/certificate-details/signer-ia5-organization.der")
                .as_slice(),
            Details::SubjectEncoding,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-mixed-ia5-cn.der")
                .as_slice(),
            Details::SubjectEncoding,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-mixed-empty-cn.der")
                .as_slice(),
            Details::SubjectValue,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-relative-contact.der")
                .as_slice(),
            Details::IssuerContactSyntax(ssi_x509::GeneralNameSyntaxErrorReason::InvalidUri),
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-bad-mailbox.der")
                .as_slice(),
            Details::IssuerContactSyntax(ssi_x509::GeneralNameSyntaxErrorReason::InvalidMailbox),
        ),
    ] {
        let context = issuer(DETAIL_ROOT, leaf)?;
        assert_eq!(
            verify_mdl_issuer_certificate_profile(&context, IsoEncodingProfile::Iso2021)
                .err()
                .map(CertificateProfileError::reason),
            Some(Reason::Details(expected))
        );
    }
    Ok(())
}

#[test]
fn every_original_contact_and_crl_uri_uses_certificate_authority_policy() -> Result<(), TestError> {
    for leaf in [
        include_bytes!("../../../vectors/certificate-details/signer-ipv4-contact-uri.der")
            .as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-ipv6-contact-uri.der")
            .as_slice(),
    ] {
        let context = issuer(DETAIL_ROOT, leaf)?;
        verify_mdl_issuer_certificate_profile(&context, IsoEncodingProfile::Iso2021)?;
    }
    let authority = ssi_x509::GeneralNameSyntaxErrorReason::InvalidUriAuthority;
    for (leaf, reason) in [
        (
            include_bytes!(
                "../../../vectors/certificate-details/signer-underscore-contact-uri.der"
            )
            .as_slice(),
            Details::IssuerContactSyntax(authority),
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-authority-crl-uri.der")
                .as_slice(),
            Details::CrlUriSyntax(authority),
        ),
    ] {
        let context = issuer(DETAIL_ROOT, leaf)?;
        assert_eq!(
            verify_mdl_issuer_certificate_profile(&context, IsoEncodingProfile::Iso2021)
                .err()
                .map(CertificateProfileError::reason),
            Some(Reason::Details(reason))
        );
    }
    Ok(())
}

#[test]
fn reader_profile_keeps_the_actual_conditional_service_policy() -> Result<(), TestError> {
    let root = include_bytes!("../../../vectors/reader-credential/root.der");
    let leaf = include_bytes!("../../../vectors/reader-services/ocsp.der");
    let credential = reader(root, leaf)?;
    let services = Services {
        root,
        leaf,
        authority: ReaderIssuingAuthorityKind::OtherReaderCa,
        endpoint: Some("https://ocsp.example.invalid/reader"),
    };
    for edition in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let profile = verify_reader_certificate_profile(&credential, &services, edition)?;
        assert!(core::ptr::eq(profile.credential(), &credential));
        assert!(core::ptr::eq(profile.ocsp().credential(), &credential));
        assert_eq!(profile.details().projections().der(), leaf);
        assert_eq!(profile.ocsp().endpoint(), services.endpoint);
        assert_eq!(profile.profile(), edition);
        assert_eq!(format!("{profile:?}"), "ReaderCertificateProfile(REDACTED)");
    }
    let contradicted = Services {
        endpoint: None,
        ..services
    };
    assert_eq!(
        verify_reader_certificate_profile(&credential, &contradicted, IsoEncodingProfile::Iso2021)
            .err()
            .map(CertificateProfileError::reason),
        Some(Reason::ReaderService(
            mdoc_trust::ReaderServicesErrorReason::ContradictoryPolicy
        ))
    );
    Ok(())
}

#[test]
fn reader_profile_validates_every_common_name_without_imposing_mdl_string_choices()
-> Result<(), TestError> {
    let root = include_bytes!("../../../vectors/certificate-details/root.der");
    for leaf in [
        include_bytes!("../../../vectors/certificate-details/reader-good.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/reader-bmp-cn.der").as_slice(),
    ] {
        let credential = reader(root, leaf)?;
        let services = Services {
            root,
            leaf,
            authority: ReaderIssuingAuthorityKind::Iaca,
            endpoint: None,
        };
        verify_reader_certificate_profile(&credential, &services, IsoEncodingProfile::Iso2021)?;
    }
    for (leaf, expected) in [
        (
            include_bytes!("../../../vectors/certificate-details/reader-ia5-organization.der")
                .as_slice(),
            Details::SubjectEncoding,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/reader-mixed-ia5-cn.der")
                .as_slice(),
            Details::SubjectEncoding,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/reader-mixed-empty-cn.der")
                .as_slice(),
            Details::SubjectValue,
        ),
    ] {
        let credential = reader(root, leaf)?;
        let services = Services {
            root,
            leaf,
            authority: ReaderIssuingAuthorityKind::Iaca,
            endpoint: None,
        };
        assert_eq!(
            verify_reader_certificate_profile(&credential, &services, IsoEncodingProfile::Iso2021)
                .err()
                .map(CertificateProfileError::reason),
            Some(Reason::Details(expected))
        );
    }
    Ok(())
}

#[test]
fn other_recognized_directory_strings_cannot_use_ia5_encoding() -> Result<(), TestError> {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/certificate-details");
    for mode in [
        "ia5-given-name",
        "ia5-surname",
        "ia5-pseudonym",
        "ia5-street",
        "ia5-postal-code",
        "ia5-organization-identifier",
    ] {
        let signer = zeroize::Zeroizing::new(
            std::fs::read(directory.join(format!("signer-{mode}.der")))
                .map_err(|_| TestError::Missing)?,
        );
        let context = issuer(DETAIL_ROOT, &signer)?;
        assert_eq!(
            verify_mdl_issuer_certificate_profile(&context, IsoEncodingProfile::Iso2021)
                .err()
                .map(CertificateProfileError::reason),
            Some(Reason::Details(Details::SubjectEncoding))
        );
        let leaf = zeroize::Zeroizing::new(
            std::fs::read(directory.join(format!("reader-{mode}.der")))
                .map_err(|_| TestError::Missing)?,
        );
        let credential = reader(DETAIL_ROOT, &leaf)?;
        let services = Services {
            root: DETAIL_ROOT,
            leaf: &leaf,
            authority: ReaderIssuingAuthorityKind::OtherReaderCa,
            endpoint: None,
        };
        assert_eq!(
            verify_reader_certificate_profile(&credential, &services, IsoEncodingProfile::Iso2021)
                .err()
                .map(CertificateProfileError::reason),
            Some(Reason::Details(Details::SubjectEncoding))
        );
    }
    Ok(())
}
