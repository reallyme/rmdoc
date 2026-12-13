// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independently signed IACA certificates under the actual selected SSI path.

mod support;

use mdoc_core::IsoEncodingProfile;
use mdoc_trust::{
    CertificateDetailsErrorReason as Details, IacaProfileError, IacaProfileErrorReason as Reason,
    IssuerCertificateScope, IssuerTrustError, IssuerTrustErrorReason, MdlIacaCertificate,
    ReaderCredentialError, SsiCertificateSignatures, SsiIssuerTrustContext,
    resolve_ssi_issuer_path, resolve_ssi_reader_credential, verify_mdl_iaca_certificate,
};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier};
use thiserror::Error;

const NOW: u64 = 1_700_000_200;
type CertificatePair = (&'static [u8], &'static [u8]);

macro_rules! pair {
    ($name:literal) => {
        (
            include_bytes!(concat!(
                "../../../vectors/iaca-profile/",
                $name,
                "-root.der"
            ))
            .as_slice(),
            include_bytes!(concat!(
                "../../../vectors/iaca-profile/",
                $name,
                "-leaf.der"
            ))
            .as_slice(),
        )
    };
}

static_assertions::assert_impl_all!(MdlIacaCertificate<'static>: zeroize::ZeroizeOnDrop, Send, Sync);
static_assertions::assert_not_impl_any!(MdlIacaCertificate<'static>: Clone, Copy, core::fmt::Display);

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic certificate configuration failed")]
    Fixture(#[from] support::TestError),
    #[error("synthetic issuer trust failed")]
    Trust(#[from] IssuerTrustError),
    #[error("synthetic reader credential failed")]
    Reader(#[from] ReaderCredentialError),
    #[error("synthetic IACA profile failed")]
    Profile(#[from] IacaProfileError),
    #[error("synthetic certificate fixture unavailable")]
    Missing,
}

fn context(
    (root, leaf): CertificatePair,
    scope: IssuerCertificateScope,
) -> Result<SsiIssuerTrustContext, TestError> {
    let configuration = support::configuration(root, NOW)?;
    let resolved = resolve_ssi_issuer_path(
        &[leaf.to_vec()],
        configuration,
        NOW,
        NOW,
        scope,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?;
    Ok(resolved.into_key_and_context()?.1)
}

fn reject(pair: CertificatePair, expected: Reason) -> Result<(), TestError> {
    let context = context(pair, IssuerCertificateScope::MobileDrivingLicence)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let error = verify_mdl_iaca_certificate(&context, profile)
            .err()
            .ok_or(TestError::Missing)?;
        assert_eq!(error.reason(), expected);
    }
    Ok(())
}

#[test]
fn actual_selected_anchor_and_original_projection_keep_their_owner() -> Result<(), TestError> {
    for pair in [
        pair!("good"),
        pair!("p384-root"),
        pair!("p521-root"),
        pair!("twenty-years-leap"),
        pair!("printable-serial"),
        pair!("two-crl-points"),
        pair!("additional-extension"),
    ] {
        let context = context(pair, IssuerCertificateScope::MobileDrivingLicence)?;
        let chain = context.decision().chain().ok_or(TestError::Missing)?;
        let anchor = chain.certs.last().ok_or(TestError::Missing)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let checked = verify_mdl_iaca_certificate(&context, profile)?;
            assert!(core::ptr::eq(checked.context(), &context));
            assert!(core::ptr::eq(checked.certificate(), anchor));
            assert_eq!(checked.projections().der(), pair.0);
            assert_eq!(checked.projections().der().as_ptr(), anchor.der.as_ptr());
            assert_eq!(checked.profile(), profile);
            assert_eq!(format!("{checked:?}"), "MdlIacaCertificate(REDACTED)");
        }
    }
    Ok(())
}

#[test]
fn explicit_draft_profile_permits_an_absent_iaca_crl_pointer() -> Result<(), TestError> {
    let context = context(
        pair!("no-crl"),
        IssuerCertificateScope::MobileDrivingLicence,
    )?;
    assert_eq!(
        verify_mdl_iaca_certificate(&context, IsoEncodingProfile::Iso2021)
            .err()
            .map(|error| error.reason()),
        Some(Reason::Details(Details::CrlExtension))
    );
    let draft = verify_mdl_iaca_certificate(&context, IsoEncodingProfile::Edition2Draft)?;
    assert!(draft.projections().crl_distribution_points().is_none());
    Ok(())
}

#[test]
fn calendar_validity_ceiling_includes_leap_days_and_rejects_the_next_second()
-> Result<(), TestError> {
    let context = context(
        pair!("twenty-years-leap"),
        IssuerCertificateScope::MobileDrivingLicence,
    )?;
    assert!(verify_mdl_iaca_certificate(&context, IsoEncodingProfile::Iso2021).is_ok());
    reject(pair!("over-twenty-years"), Reason::ValidityRejected)
}

#[test]
fn iaca_usage_constraints_and_key_identifier_have_exact_reasons() -> Result<(), TestError> {
    for (index, (pair, expected)) in [
        (pair!("no-path-length"), Reason::ConstraintsRejected),
        (pair!("path-length-one"), Reason::ConstraintsRejected),
        (pair!("digital-signature"), Reason::KeyUsageRejected),
        (pair!("no-crl-sign"), Reason::KeyUsageRejected),
        (pair!("noncritical-bc"), Reason::ExtensionRejected),
        (pair!("noncritical-ku"), Reason::ExtensionRejected),
        (pair!("critical-ski"), Reason::ExtensionRejected),
        (pair!("sha256-ski"), Reason::KeyIdentifierRejected),
        (pair!("critical-crl"), Reason::ExtensionRejected),
    ]
    .into_iter()
    .enumerate()
    {
        let outcome = reject(pair, expected);
        assert!(outcome.is_ok(), "IACA policy case {index}: {outcome:?}");
    }
    Ok(())
}

#[test]
fn shared_path_validation_rejects_unhandled_critical_root_extensions() {
    for pair in [pair!("critical-contact"), pair!("critical-extra")] {
        let error = context(pair, IssuerCertificateScope::MobileDrivingLicence).err();
        assert!(matches!(
            error,
            Some(TestError::Trust(error))
                if error.reason() == IssuerTrustErrorReason::PathRejected
        ));
    }
}

#[test]
fn original_names_contacts_and_each_present_crl_field_are_checked() -> Result<(), TestError> {
    for (pair, expected) in [
        (pair!("no-cn"), Reason::NameRejected),
        (
            pair!("utf8-country"),
            Reason::Details(Details::SubjectEncoding),
        ),
        (
            pair!("utf8-serial"),
            Reason::Details(Details::SubjectEncoding),
        ),
        (pair!("bmp-cn"), Reason::Details(Details::SubjectEncoding)),
        (
            pair!("bmp-organization"),
            Reason::Details(Details::SubjectEncoding),
        ),
        (
            pair!("no-contact"),
            Reason::Details(Details::IssuerContactMissing),
        ),
        (
            pair!("dns-contact"),
            Reason::Details(Details::IssuerContactRejected),
        ),
        (
            pair!("reasons-zero"),
            Reason::Details(Details::CrlForbiddenFields),
        ),
        (
            pair!("crl-issuer"),
            Reason::Details(Details::CrlForbiddenFields),
        ),
        (pair!("empty-crl-uri"), Reason::Details(Details::CrlUri)),
    ] {
        reject(pair, expected)?;
    }
    Ok(())
}

#[test]
fn generic_mdoc_scope_cannot_supply_an_mdl_iaca_profile_receipt() -> Result<(), TestError> {
    let context = context(pair!("good"), IssuerCertificateScope::GenericMdoc)?;
    assert_eq!(
        verify_mdl_iaca_certificate(&context, IsoEncodingProfile::Iso2021)
            .err()
            .map(|error| error.reason()),
        Some(Reason::ScopeRejected)
    );
    Ok(())
}

#[test]
fn a_configured_legacy_zero_serial_cannot_mint_an_iso_iaca_receipt() -> Result<(), TestError> {
    reject(pair!("zero-serial"), Reason::SerialRejected)
}

#[test]
fn large_noncritical_extensions_keep_the_shared_certificate_size_bound() -> Result<(), TestError> {
    const LEGACY_CERTIFICATE_EXTRACTION_LIMIT: usize = 16_384;
    let pair = pair!("large-extension");
    assert!(pair.0.len() > LEGACY_CERTIFICATE_EXTRACTION_LIMIT);
    assert!(pair.0.len() <= ssi_x509::MAX_X509_CERTIFICATE_DER_BYTES);
    let context = context(pair, IssuerCertificateScope::MobileDrivingLicence)?;
    let checked = verify_mdl_iaca_certificate(&context, IsoEncodingProfile::Iso2021)?;
    assert_eq!(checked.projections().der(), pair.0);
    Ok(())
}

#[test]
fn large_document_signer_and_reader_certificates_use_the_original_spki() -> Result<(), TestError> {
    const LEGACY_CERTIFICATE_EXTRACTION_LIMIT: usize = 16_384;
    let issuer_pair = pair!("large-document-signer");
    assert!(issuer_pair.1.len() > LEGACY_CERTIFICATE_EXTRACTION_LIMIT);
    let context = context(issuer_pair, IssuerCertificateScope::MobileDrivingLicence)?;
    let chain = context.decision().chain().ok_or(TestError::Missing)?;
    let leaf = chain.certs.first().ok_or(TestError::Missing)?;
    assert_eq!(leaf.der.as_slice(), issuer_pair.1);

    let (root, leaf) = pair!("large-reader");
    assert!(leaf.len() > LEGACY_CERTIFICATE_EXTRACTION_LIMIT);
    let mut configuration = support::configuration(root, NOW)?;
    configuration.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
        ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(TestError::Missing)?,
    )];
    configuration.policy.require_positive_leaf_serial = true;
    let reader = resolve_ssi_reader_credential(
        &[leaf.to_vec()],
        configuration,
        NOW,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?;
    assert_eq!(reader.public_key_bytes().len(), 65);
    Ok(())
}
