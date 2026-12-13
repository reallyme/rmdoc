// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real synthetic reader certificate paths and supported Table B.6 predicates.
#[path = "support/mod.rs"]
mod support;
use mdoc_trust::{
    IssuerTrustErrorReason, ReaderCredentialError, ReaderCredentialErrorReason as Reason,
    ResolvedReaderCredential, SsiCertificateSignatures, resolve_ssi_reader_credential,
};
use ssi_trust::{StatusRequirement, TrustConfig, TrustOutcome};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier};
use thiserror::Error;
const ROOT: &[u8] = include_bytes!("../../../vectors/reader-credential/root.der");
const LEAF: &[u8] = include_bytes!("../../../vectors/reader-credential/good.der");
const KEY: &[u8] = include_bytes!("../../../vectors/reader-credential/public-key.bin");
const NOW: u64 = 1_700_000_200;
#[derive(Debug, Error)]
enum TestError {
    #[error("reader credential failed")]
    Credential(#[from] ReaderCredentialError),
    #[error("synthetic trust fixture failed")]
    Trust(#[from] support::TestError),
    #[error("synthetic fixture unavailable")]
    Fixture,
}
static_assertions::assert_impl_all!(ResolvedReaderCredential:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(ResolvedReaderCredential:Clone,Copy,core::fmt::Display);
fn cfg(root: &[u8]) -> Result<TrustConfig, TestError> {
    let mut cfg = support::configuration(root, NOW)?;
    cfg.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
        ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(TestError::Fixture)?,
    )];
    cfg.policy.require_positive_leaf_serial = true;
    Ok(cfg)
}
fn rejected(leaf: &[u8], reason: Reason) -> Result<(), TestError> {
    let result = resolve_ssi_reader_credential(
        &[leaf.to_vec()],
        cfg(ROOT)?,
        NOW,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    );
    assert_eq!(result.err().map(|e| e.reason()), Some(reason));
    Ok(())
}
#[test]
fn selected_key_current_path_reader_purpose_and_status_snapshot_are_retained()
-> Result<(), TestError> {
    for leaf in [
        LEAF,
        include_bytes!("../../../vectors/reader-credential/draft-purpose.der").as_slice(),
    ] {
        let status = support::Status::new(None);
        let credential = resolve_ssi_reader_credential(
            &[leaf.to_vec()],
            cfg(ROOT)?,
            NOW,
            &SsiCertificateSignatures,
            &status,
        )?;
        assert_eq!(credential.public_key_bytes(), KEY);
        assert_eq!(credential.evaluated_at(), NOW);
        assert_eq!(status.calls.get(), 1);
        assert_eq!(status.seen_time.get(), NOW);
        assert_eq!(credential.decision().outcome(), TrustOutcome::Trusted);
        assert_eq!(
            credential.configuration().now.unix_timestamp(),
            1_700_000_200
        );
        let chain = credential.decision().chain().ok_or(TestError::Fixture)?;
        assert_eq!(chain.certs[0].der, leaf);
        assert_eq!(chain.certs[1].der, ROOT);
        assert_eq!(
            format!("{credential:?}"),
            "ResolvedReaderCredential(REDACTED)"
        );
    }
    Ok(())
}
#[test]
fn exact_maximum_reader_validity_passes_and_one_second_over_rejects() -> Result<(), TestError> {
    let leaf = include_bytes!("../../../vectors/reader-credential/max-duration.der");
    assert!(
        resolve_ssi_reader_credential(
            &[leaf.to_vec()],
            cfg(ROOT)?,
            NOW,
            &SsiCertificateSignatures,
            &support::Status::new(None)
        )
        .is_ok()
    );
    rejected(
        include_bytes!("../../../vectors/reader-credential/long-duration.der"),
        Reason::ValidityRejected,
    )
}
#[test]
fn available_reader_certificate_profile_fields_fail_with_precise_reasons() -> Result<(), TestError>
{
    for (leaf, reason) in [
        (
            include_bytes!("../../../vectors/reader-credential/no-cn.der").as_slice(),
            Reason::SubjectRejected,
        ),
        (
            include_bytes!("../../../vectors/reader-credential/extra-usage.der").as_slice(),
            Reason::KeyUsageRejected,
        ),
        (
            include_bytes!("../../../vectors/reader-credential/noncritical-ku.der").as_slice(),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/reader-credential/noncritical-eku.der").as_slice(),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/reader-credential/critical-extra.der").as_slice(),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/reader-credential/no-ski.der").as_slice(),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/reader-credential/no-crl.der").as_slice(),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/reader-credential/wrong-ski.der").as_slice(),
            Reason::KeyIdentifierRejected,
        ),
    ] {
        rejected(leaf, reason)?;
    }
    Ok(())
}
#[test]
fn wrong_role_expired_future_and_unknown_critical_paths_reject() -> Result<(), TestError> {
    for leaf in [
        include_bytes!("../../../vectors/reader-credential/wrong-purpose.der").as_slice(),
        include_bytes!("../../../vectors/reader-credential/expired.der").as_slice(),
        include_bytes!("../../../vectors/reader-credential/future.der").as_slice(),
        include_bytes!("../../../vectors/reader-credential/unknown-critical.der").as_slice(),
    ] {
        rejected(
            leaf,
            Reason::CertificatePath(IssuerTrustErrorReason::PathRejected.into()),
        )?;
    }
    Ok(())
}
#[test]
fn configuration_cannot_choose_a_different_purpose_or_waive_required_status()
-> Result<(), TestError> {
    for mode in 0..4 {
        let mut config = cfg(ROOT)?;
        let expected = match mode {
            0 => {
                config.policy.require_positive_leaf_serial = false;
                Reason::ConfigurationRejected
            }
            1 => {
                config.policy.required_leaf_eku_any_of.clear();
                Reason::ConfigurationRejected
            }
            2 => {
                config.evaluation.status_policy.leaf = StatusRequirement::Optional;
                Reason::CertificatePath(IssuerTrustErrorReason::ConfigurationRejected.into())
            }
            _ => {
                config.now += time::Duration::SECOND;
                Reason::CertificatePath(IssuerTrustErrorReason::SigningTimeMismatch.into())
            }
        };
        let status = support::Status::new(None);
        assert_eq!(
            resolve_ssi_reader_credential(
                &[LEAF.to_vec()],
                config,
                NOW,
                &SsiCertificateSignatures,
                &status
            )
            .err()
            .map(|e| e.reason()),
            Some(expected)
        );
        assert_eq!(status.calls.get(), 0);
    }
    Ok(())
}
#[test]
fn revoked_or_indeterminate_current_certificate_status_never_returns_a_credential()
-> Result<(), TestError> {
    for (status, reason) in [
        (
            ssi_revocation::StatusCheckError::Revoked,
            IssuerTrustErrorReason::Revoked,
        ),
        (
            ssi_revocation::StatusCheckError::Unavailable,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
    ] {
        let checker = support::Status::new(Some(status));
        assert_eq!(
            resolve_ssi_reader_credential(
                &[LEAF.to_vec()],
                cfg(ROOT)?,
                NOW,
                &SsiCertificateSignatures,
                &checker
            )
            .err()
            .map(|e| e.reason()),
            Some(Reason::CertificatePath(reason.into()))
        );
        assert_eq!(checker.seen_time.get(), NOW);
        assert_eq!(checker.calls.get(), 1);
    }
    Ok(())
}
#[test]
fn configured_anchor_and_parent_key_identifier_cannot_be_substituted() -> Result<(), TestError> {
    let foreign = include_bytes!("../../../vectors/reader-credential/foreign-root.der");
    assert_eq!(
        resolve_ssi_reader_credential(
            &[LEAF.to_vec()],
            cfg(foreign)?,
            NOW,
            &SsiCertificateSignatures,
            &support::Status::new(None)
        )
        .err()
        .map(|e| e.reason()),
        Some(Reason::CertificatePath(
            IssuerTrustErrorReason::PathRejected.into()
        ))
    );
    let root = include_bytes!("../../../vectors/reader-credential/root-wrong-ski.der");
    assert_eq!(
        resolve_ssi_reader_credential(
            &[LEAF.to_vec()],
            cfg(root)?,
            NOW,
            &SsiCertificateSignatures,
            &support::Status::new(None)
        )
        .err()
        .map(|e| e.reason()),
        Some(Reason::CertificatePath(
            IssuerTrustErrorReason::PathRejected.into()
        ))
    );
    Ok(())
}
#[test]
fn alternate_valid_leaf_key_is_derived_from_the_actual_selected_certificate()
-> Result<(), TestError> {
    let leaf = include_bytes!("../../../vectors/reader-credential/alternate-key.der");
    let credential = resolve_ssi_reader_credential(
        &[leaf.to_vec()],
        cfg(ROOT)?,
        NOW,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?;
    let spki =
        ssi_x509::certificate_subject_public_key_info(leaf).map_err(|_| TestError::Fixture)?;
    let expected = spki.public_key.into_zeroizing();
    assert_ne!(credential.public_key_bytes(), KEY);
    assert_eq!(credential.public_key_bytes(), expected.as_slice());
    Ok(())
}

#[test]
fn valid_rsa_certificate_signature_is_outside_the_reader_profile() -> Result<(), TestError> {
    let root = include_bytes!("../../../vectors/reader-credential/rsa-root.der");
    let leaf = include_bytes!("../../../vectors/reader-credential/rsa-signed.der");
    assert_eq!(
        resolve_ssi_reader_credential(
            &[leaf.to_vec()],
            cfg(root)?,
            NOW,
            &SsiCertificateSignatures,
            &support::Status::new(None)
        )
        .err()
        .map(|error| error.reason()),
        Some(Reason::SignatureRejected)
    );
    Ok(())
}

#[test]
fn reader_suite_and_uncompressed_key_come_from_the_actual_selected_leaf() -> Result<(), TestError> {
    use mdoc_trust::ReaderSignatureSuite;
    for (leaf, key, suite) in [
        (LEAF, KEY, ReaderSignatureSuite::Es256P256),
        (
            include_bytes!("../../../vectors/reader-credential/p384.der").as_slice(),
            include_bytes!("../../../vectors/reader-credential/p384-public-key.bin").as_slice(),
            ReaderSignatureSuite::Es384P384,
        ),
        (
            include_bytes!("../../../vectors/reader-credential/p521.der").as_slice(),
            include_bytes!("../../../vectors/reader-credential/p521-public-key.bin").as_slice(),
            ReaderSignatureSuite::Es512P521,
        ),
    ] {
        let status = support::Status::new(None);
        let supplied = zeroize::Zeroizing::new(vec![leaf.to_vec()]);
        let credential = resolve_ssi_reader_credential(
            &supplied,
            cfg(ROOT)?,
            NOW,
            &SsiCertificateSignatures,
            &status,
        )?;
        assert_eq!(credential.signature_suite(), suite);
        assert_eq!(credential.public_key_bytes(), key);
        assert_eq!(
            credential
                .decision()
                .chain()
                .and_then(|chain| chain.certs.first())
                .map(|cert| cert.der.as_slice()),
            Some(leaf)
        );
        assert_eq!(status.calls.get(), 1);
        assert_eq!(status.seen_time.get(), NOW);
    }
    Ok(())
}

#[test]
fn valid_compressed_wider_curve_certificates_do_not_enter_the_uncompressed_reader_lane()
-> Result<(), TestError> {
    for leaf in [
        include_bytes!("../../../vectors/reader-credential/p384-compressed.der").as_slice(),
        include_bytes!("../../../vectors/reader-credential/p521-compressed.der").as_slice(),
    ] {
        rejected(
            leaf,
            Reason::CertificatePath(IssuerTrustErrorReason::UnsupportedIssuerKey.into()),
        )?;
    }
    Ok(())
}

#[test]
fn certificate_curve_and_hash_are_independent_for_all_nist_pairs_and_s_ranges()
-> Result<(), TestError> {
    macro_rules! pair {
        ($stem:literal) => {
            (
                include_bytes!(concat!(
                    "../../../vectors/certificate-pairs/",
                    $stem,
                    "-root.der"
                ))
                .as_slice(),
                include_bytes!(concat!(
                    "../../../vectors/certificate-pairs/",
                    $stem,
                    "-leaf.der"
                ))
                .as_slice(),
            )
        };
    }
    for (root, leaf) in [
        pair!("p256-sha256-low"),
        pair!("p256-sha256-high"),
        pair!("p256-sha384-low"),
        pair!("p256-sha384-high"),
        pair!("p256-sha512-low"),
        pair!("p256-sha512-high"),
        pair!("p384-sha256-low"),
        pair!("p384-sha256-high"),
        pair!("p384-sha384-low"),
        pair!("p384-sha384-high"),
        pair!("p384-sha512-low"),
        pair!("p384-sha512-high"),
        pair!("p521-sha256-low"),
        pair!("p521-sha256-high"),
        pair!("p521-sha384-low"),
        pair!("p521-sha384-high"),
        pair!("p521-sha512-low"),
        pair!("p521-sha512-high"),
    ] {
        let status = support::Status::new(None);
        let credential = resolve_ssi_reader_credential(
            &[leaf.to_vec()],
            cfg(root)?,
            NOW,
            &SsiCertificateSignatures,
            &status,
        )?;
        assert_eq!(credential.public_key_bytes(), KEY);
        assert_eq!(status.calls.get(), 1);
        assert_eq!(status.seen_time.get(), NOW);
        let chain = credential.decision().chain().ok_or(TestError::Fixture)?;
        assert_eq!(chain.certs[0].der, leaf);
        assert_eq!(chain.certs[1].der, root);
        let mut tampered = zeroize::Zeroizing::new(leaf.to_vec());
        *tampered.last_mut().ok_or(TestError::Fixture)? ^= 1;
        let error = resolve_ssi_reader_credential(
            &[tampered.to_vec()],
            cfg(root)?,
            NOW,
            &SsiCertificateSignatures,
            &support::Status::new(None),
        )
        .err()
        .ok_or(TestError::Fixture)?;
        assert_eq!(
            error.reason(),
            Reason::CertificatePath(IssuerTrustErrorReason::PathRejected.into())
        );
    }
    Ok(())
}
