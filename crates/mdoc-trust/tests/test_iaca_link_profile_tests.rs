// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed rollover fields, exact source binding and required current status.
mod support;
use mdoc_core::IsoEncodingProfile;
use mdoc_trust::{
    CertificateDetailsErrorReason as Details, CertificateProfileError,
    CertificateProfileErrorReason as Reason, CertificateSignatureErrorReason,
    IacaLinkCertificateProfile, IacaProfileErrorReason as Field, IssuerCertificateScope,
    IssuerTrustError, SsiCertificateSignatures, SsiIssuerTrustContext, resolve_ssi_issuer_path,
    verify_iaca_link_certificate_profile, verify_mdl_iaca_certificate,
};
use ssi_revocation::{StatusCheckError, StatusChecker};
use ssi_trust::{SignatureVerifier, SignatureVerifyError};
use ssi_x509::{X509Certificate, X509Chain};
use std::{cell::Cell, path::Path};
use thiserror::Error;
use zeroize::Zeroizing;

const NOW: u64 = 1_700_000_200;
const OLD: &[u8] = include_bytes!("../../../vectors/iaca-profile/good-root.der");
const OLD_SIGNER: &[u8] = include_bytes!("../../../vectors/iaca-profile/profile-signer.der");
static_assertions::assert_impl_all!(IacaLinkCertificateProfile<'static>: zeroize::ZeroizeOnDrop, Send, Sync);
static_assertions::assert_not_impl_any!(IacaLinkCertificateProfile<'static>: Clone, Copy, core::fmt::Display);

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic setup failed")]
    Setup(#[from] support::TestError),
    #[error("synthetic path failed")]
    Trust(#[from] IssuerTrustError),
    #[error("synthetic IACA fields failed")]
    Iaca(#[from] mdoc_trust::IacaProfileError),
    #[error("synthetic link fields failed")]
    Profile(#[from] CertificateProfileError),
    #[error("synthetic fixture unavailable")]
    Missing,
}
fn fixture(name: &str) -> Result<Zeroizing<Vec<u8>>, TestError> {
    Ok(Zeroizing::new(
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vectors/iaca-link")
                .join(name),
        )
        .map_err(|_| TestError::Missing)?,
    ))
}
fn context(root: &[u8], leaf: &[u8]) -> Result<SsiIssuerTrustContext, TestError> {
    context_at(root, leaf, NOW, NOW)
}
fn context_at(
    root: &[u8],
    leaf: &[u8],
    signed: u64,
    current: u64,
) -> Result<SsiIssuerTrustContext, TestError> {
    let mut cfg = support::configuration(root, signed)?;
    cfg.policy.require_positive_leaf_serial = true;
    let presented = Zeroizing::new(vec![leaf.to_vec()]);
    Ok(resolve_ssi_issuer_path(
        &presented,
        cfg,
        signed,
        current,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?
    .into_key_and_context()?
    .1)
}

struct Status<'a> {
    expected: &'a [u8],
    reason: Option<StatusCheckError>,
    calls: Cell<u32>,
}
impl StatusChecker for Status<'_> {
    fn check(&self, certificate: &X509Certificate, at: u64) -> Result<(), StatusCheckError> {
        if certificate.der != self.expected || at != NOW {
            return Err(StatusCheckError::InvalidList);
        }
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(StatusCheckError::Unavailable)?,
        );
        self.reason.map_or(Ok(()), Err)
    }
}
struct Signatures<'a> {
    expected: &'a [u8],
    calls: Cell<u32>,
}
impl SignatureVerifier for Signatures<'_> {
    fn verify_chain(
        &self,
        chain: &X509Chain,
        at: time::OffsetDateTime,
    ) -> Result<(), SignatureVerifyError> {
        if chain.certs.len() != 2
            || chain.certs.first().map(|cert| cert.der.as_slice()) != Some(self.expected)
            || chain.certs.last().map(|cert| cert.der.as_slice()) != Some(OLD)
            || u64::try_from(at.unix_timestamp()).ok() != Some(NOW)
        {
            return Err(SignatureVerifyError::BackendFailure);
        }
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(SignatureVerifyError::BackendFailure)?,
        );
        SsiCertificateSignatures.verify_chain(chain, at)
    }
}

#[test]
fn same_and_changed_dn_links_bind_real_keys_names_clocks_and_status() -> Result<(), TestError> {
    let old_context = context(OLD, OLD_SIGNER)?;
    for (root, signer, link) in [
        ("same-root.der", "same-signer.der", "same-good.der"),
        ("changed-root.der", "changed-signer.der", "changed-good.der"),
    ] {
        let root = fixture(root)?;
        let signer = fixture(signer)?;
        let link = fixture(link)?;
        let new_context = context(&root, &signer)?;
        for edition in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let old = verify_mdl_iaca_certificate(&old_context, edition)?;
            let new = verify_mdl_iaca_certificate(&new_context, edition)?;
            let status = Status {
                expected: &link,
                reason: None,
                calls: Cell::new(0),
            };
            let signatures = Signatures {
                expected: &link,
                calls: Cell::new(0),
            };
            let receipt =
                verify_iaca_link_certificate_profile(&old, &new, &link, &signatures, &status)?;
            assert!(core::ptr::eq(receipt.old_iaca(), &old));
            assert!(core::ptr::eq(receipt.new_iaca(), &new));
            assert_eq!(receipt.certificate().der, *link);
            assert_eq!(status.calls.get(), 1);
            assert_eq!(signatures.calls.get(), 1);
            assert_eq!(
                format!("{receipt:?}"),
                "IacaLinkCertificateProfile(REDACTED)"
            );
        }
    }
    Ok(())
}

#[test]
fn signed_invalid_link_fields_fail_before_provider_side_effects() -> Result<(), TestError> {
    let old_context = context(OLD, OLD_SIGNER)?;
    let root = fixture("changed-root.der")?;
    let signer = fixture("changed-signer.der")?;
    let new_context = context(&root, &signer)?;
    let old = verify_mdl_iaca_certificate(&old_context, IsoEncodingProfile::Iso2021)?;
    let new = verify_mdl_iaca_certificate(&new_context, IsoEncodingProfile::Iso2021)?;
    for (name, expected) in [
        ("changed-missing-san.der", Field::NameRejected),
        ("changed-wrong-san.der", Field::NameRejected),
        ("changed-wrong-key.der", Field::KeyRejected),
        ("changed-wrong-aki.der", Field::KeyIdentifierRejected),
        ("changed-wrong-ski.der", Field::KeyIdentifierRejected),
        ("changed-zero-serial.der", Field::SerialRejected),
        ("changed-late-expiry.der", Field::ValidityRejected),
        ("changed-expired.der", Field::ValidityRejected),
        ("changed-extra-usage.der", Field::KeyUsageRejected),
        ("changed-path-length.der", Field::ConstraintsRejected),
        ("changed-critical-contact.der", Field::ExtensionRejected),
        (
            "changed-missing-contact.der",
            Field::Details(Details::IssuerContactMissing),
        ),
        ("changed-missing-aki.der", Field::ExtensionRejected),
    ] {
        let der = fixture(name)?;
        let status = Status {
            expected: &der,
            reason: None,
            calls: Cell::new(0),
        };
        let signatures = Signatures {
            expected: &der,
            calls: Cell::new(0),
        };
        assert_eq!(
            verify_iaca_link_certificate_profile(&old, &new, &der, &signatures, &status)
                .err()
                .map(CertificateProfileError::reason),
            Some(Reason::Link(expected)),
            "{name}"
        );
        assert_eq!(status.calls.get(), 0);
        assert_eq!(signatures.calls.get(), 0);
    }
    Ok(())
}

#[test]
fn signature_current_status_and_profile_mismatches_cannot_create_link_receipts()
-> Result<(), TestError> {
    let old_context = context(OLD, OLD_SIGNER)?;
    let root = fixture("same-root.der")?;
    let signer = fixture("same-signer.der")?;
    let new_context = context(&root, &signer)?;
    let old = verify_mdl_iaca_certificate(&old_context, IsoEncodingProfile::Iso2021)?;
    let new = verify_mdl_iaca_certificate(&new_context, IsoEncodingProfile::Iso2021)?;
    let link = fixture("same-good.der")?;
    for reason in [
        StatusCheckError::Revoked,
        StatusCheckError::Suspended,
        StatusCheckError::Unknown,
        StatusCheckError::Expired,
        StatusCheckError::Unavailable,
        StatusCheckError::InvalidSignature,
    ] {
        let status = Status {
            expected: &link,
            reason: Some(reason),
            calls: Cell::new(0),
        };
        assert_eq!(
            verify_iaca_link_certificate_profile(
                &old,
                &new,
                &link,
                &SsiCertificateSignatures,
                &status
            )
            .err()
            .map(CertificateProfileError::reason),
            Some(Reason::LinkStatus(reason))
        );
        assert_eq!(status.calls.get(), 1);
    }
    let mut damaged = Zeroizing::new(link.to_vec());
    *damaged.last_mut().ok_or(TestError::Missing)? ^= 1;
    let status = Status {
        expected: &damaged,
        reason: None,
        calls: Cell::new(0),
    };
    assert_eq!(
        verify_iaca_link_certificate_profile(
            &old,
            &new,
            &damaged,
            &SsiCertificateSignatures,
            &status
        )
        .err()
        .map(CertificateProfileError::reason),
        Some(Reason::LinkSignature(
            CertificateSignatureErrorReason::Invalid
        ))
    );
    assert_eq!(status.calls.get(), 0);
    let other_edition =
        verify_mdl_iaca_certificate(&new_context, IsoEncodingProfile::Edition2Draft)?;
    assert_eq!(
        verify_iaca_link_certificate_profile(
            &old,
            &other_edition,
            &link,
            &SsiCertificateSignatures,
            &status
        )
        .err()
        .map(CertificateProfileError::reason),
        Some(Reason::LinkContextMismatch)
    );
    Ok(())
}

#[test]
fn link_profile_binds_distinct_signing_and_current_snapshots() -> Result<(), TestError> {
    const SIGNED: u64 = 1_700_000_180;
    let root = fixture("changed-root.der")?;
    let signer = fixture("changed-signer.der")?;
    let link = fixture("changed-good.der")?;
    let old_context = context_at(OLD, OLD_SIGNER, SIGNED, NOW)?;
    let new_context = context_at(&root, &signer, SIGNED, NOW)?;
    let old = verify_mdl_iaca_certificate(&old_context, IsoEncodingProfile::Iso2021)?;
    let new = verify_mdl_iaca_certificate(&new_context, IsoEncodingProfile::Iso2021)?;
    let status = Status {
        expected: &link,
        reason: None,
        calls: Cell::new(0),
    };
    let receipt = verify_iaca_link_certificate_profile(
        &old,
        &new,
        &link,
        &SsiCertificateSignatures,
        &status,
    )?;
    assert_eq!(receipt.old_iaca().context().evaluated_at(), NOW);
    assert_eq!(
        receipt
            .new_iaca()
            .context()
            .configuration()
            .now
            .unix_timestamp(),
        i64::try_from(SIGNED).map_err(|_| TestError::Missing)?
    );
    assert_eq!(status.calls.get(), 1);
    for (signed, current) in [(NOW, NOW), (SIGNED, NOW + 1)] {
        let other = context_at(&root, &signer, signed, current)?;
        let other = verify_mdl_iaca_certificate(&other, IsoEncodingProfile::Iso2021)?;
        assert_eq!(
            verify_iaca_link_certificate_profile(
                &old,
                &other,
                &link,
                &SsiCertificateSignatures,
                &status
            )
            .err()
            .map(CertificateProfileError::reason),
            Some(Reason::LinkContextMismatch)
        );
    }
    assert_eq!(status.calls.get(), 1);
    Ok(())
}
