// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real synthetic certificate signatures and typed trust/status/time boundaries.

mod support;
use mdoc_trust::{
    IssuerCertificateScope, IssuerTrustErrorReason, ResolvedIssuerPath, SsiCertificateSignatures,
    SsiIssuerTrustContext, resolve_ssi_issuer_path,
};
use ssi_revocation::StatusCheckError;
use ssi_trust::{SignatureVerifier, SignatureVerifyError, StatusRequirement, TrustOutcome};
use ssi_x509::X509Chain;
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::{LEAF, NOW, ROOT, SIGNED, Status, TestError, configuration};

assert_impl_all!(ResolvedIssuerPath:zeroize::ZeroizeOnDrop);
assert_impl_all!(SsiIssuerTrustContext:zeroize::ZeroizeOnDrop);
assert_not_impl_any!(ResolvedIssuerPath:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(SsiIssuerTrustContext:Clone,Copy,core::fmt::Display);

#[test]
fn real_path_uses_signed_time_and_current_status_with_protected_context() -> Result<(), TestError> {
    let status = Status::new(None);
    let resolved = resolve_ssi_issuer_path(
        &[LEAF.to_vec()],
        configuration(ROOT, SIGNED)?,
        SIGNED,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &status,
    )?;
    assert_eq!(format!("{resolved:?}"), "ResolvedIssuerPath(REDACTED)");
    assert_eq!(resolved.signer_validity(), (1_699_999_900, 1_700_000_100));
    assert!(resolved.signer_validity().1 < NOW);
    let (key, context) = resolved.into_key_and_context()?;
    assert_eq!(key.len(), 65);
    assert_eq!(status.calls.get(), 1);
    assert_eq!(status.seen_time.get(), NOW);
    assert_eq!(context.evaluated_at(), NOW);
    assert_eq!(context.configuration().now.unix_timestamp(), 1_700_000_000);
    assert_eq!(context.decision().outcome(), TrustOutcome::Trusted);
    assert_eq!(
        context.decision().chain().ok_or(TestError::Fixture)?.certs[0].der,
        LEAF
    );
    assert_eq!(
        context.decision().chain().ok_or(TestError::Fixture)?.certs[1].der,
        ROOT
    );
    assert_eq!(format!("{context:?}"), "SsiIssuerTrustContext(REDACTED)");
    Ok(())
}

#[test]
fn untrusted_or_forged_paths_never_reach_status_checks() -> Result<(), TestError> {
    for (root, leaf) in [
        (
            include_bytes!("../../../vectors/issuer-trust/foreign-root.der").as_slice(),
            LEAF,
        ),
        (
            ROOT,
            include_bytes!("../../../vectors/issuer-trust/forged-leaf.der").as_slice(),
        ),
        (
            ROOT,
            include_bytes!("../../../vectors/issuer-trust/wrong-purpose.der").as_slice(),
        ),
        (
            ROOT,
            include_bytes!("../../../vectors/issuer-trust/unknown-critical.der").as_slice(),
        ),
    ] {
        let status = Status::new(None);
        let error = resolve_ssi_issuer_path(
            &[leaf.to_vec()],
            configuration(root, SIGNED)?,
            SIGNED,
            NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &status,
        )
        .err()
        .ok_or(TestError::Fixture)?;
        assert_eq!(error.reason(), IssuerTrustErrorReason::PathRejected);
        assert_eq!(status.calls.get(), 0);
    }
    Ok(())
}

#[test]
fn revocation_is_conclusive_and_missing_or_stale_status_is_indeterminate() -> Result<(), TestError>
{
    for (source, expected) in [
        (StatusCheckError::Revoked, IssuerTrustErrorReason::Revoked),
        (
            StatusCheckError::Suspended,
            IssuerTrustErrorReason::Suspended,
        ),
        (
            StatusCheckError::Expired,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
        (
            StatusCheckError::Unavailable,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
        (
            StatusCheckError::Unknown,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
        (
            StatusCheckError::InvalidSignature,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
        (
            StatusCheckError::InvalidList,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
        (
            StatusCheckError::Unsupported,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
    ] {
        let status = Status::new(Some(source));
        let error = resolve_ssi_issuer_path(
            &[LEAF.to_vec()],
            configuration(ROOT, SIGNED)?,
            SIGNED,
            NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &status,
        )
        .err()
        .ok_or(TestError::Fixture)?;
        assert_eq!(error.reason(), expected);
        assert_eq!(status.seen_time.get(), NOW);
    }
    Ok(())
}

#[test]
fn explicit_configuration_cannot_silently_weaken_required_policy() -> Result<(), TestError> {
    for choice in 0..8 {
        let mut cfg = configuration(ROOT, SIGNED)?;
        match choice {
            0 => cfg.policy.require_v3 = false,
            1 => cfg.policy.require_leaf_digital_signature = false,
            2 => cfg.policy.required_leaf_eku_any_of.clear(),
            3 => cfg.policy.reject_unknown_critical_extensions = false,
            4 => cfg.evaluation.status_policy.leaf = StatusRequirement::Optional,
            5 => cfg.evaluation.status_policy.intermediates = StatusRequirement::Exempt,
            6 => cfg.policy.require_leaf_not_ca = false,
            _ => cfg.trust_roots.clear(),
        }
        let status = Status::new(None);
        let error = resolve_ssi_issuer_path(
            &[LEAF.to_vec()],
            cfg,
            SIGNED,
            NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &status,
        )
        .err()
        .ok_or(TestError::Fixture)?;
        assert_eq!(
            error.reason(),
            IssuerTrustErrorReason::ConfigurationRejected
        );
        assert_eq!(status.calls.get(), 0);
    }
    Ok(())
}

#[test]
fn time_anchor_and_key_boundaries_do_not_become_issuer_success() -> Result<(), TestError> {
    let status = Status::new(None);
    for current in [1_699_999_999, u64::MAX] {
        let error = resolve_ssi_issuer_path(
            &[LEAF.to_vec()],
            configuration(ROOT, SIGNED)?,
            SIGNED,
            current,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &status,
        )
        .err()
        .ok_or(TestError::Fixture)?;
        assert_eq!(error.reason(), IssuerTrustErrorReason::InvalidTime);
    }
    let mut cfg = configuration(ROOT, SIGNED)?;
    cfg.now += time::Duration::nanoseconds(1);
    let error = resolve_ssi_issuer_path(
        &[LEAF.to_vec()],
        cfg,
        SIGNED,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &status,
    )
    .err()
    .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason(), IssuerTrustErrorReason::SigningTimeMismatch);
    let error = resolve_ssi_issuer_path(
        &[LEAF.to_vec()],
        configuration(ROOT, NOW)?,
        SIGNED,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &status,
    )
    .err()
    .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason(), IssuerTrustErrorReason::SigningTimeMismatch);
    let error = resolve_ssi_issuer_path(
        &[LEAF.to_vec()],
        configuration(ROOT, SIGNED)?,
        SIGNED,
        1_699_999_999,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &status,
    )
    .err()
    .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason(), IssuerTrustErrorReason::InvalidTime);
    let expired = include_bytes!("../../../vectors/issuer-trust/root-expired.der");
    let error = resolve_ssi_issuer_path(
        &[LEAF.to_vec()],
        configuration(expired, SIGNED)?,
        SIGNED,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &status,
    )
    .err()
    .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason(), IssuerTrustErrorReason::AnchorNotCurrent);
    let leaf = include_bytes!("../../../vectors/issuer-trust/ed25519-leaf.der");
    let error = resolve_ssi_issuer_path(
        &[leaf.to_vec()],
        configuration(ROOT, SIGNED)?,
        SIGNED,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &status,
    )
    .err()
    .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason(), IssuerTrustErrorReason::UnsupportedIssuerKey);
    Ok(())
}

#[test]
fn mdl_country_and_state_linkage_is_explicit_and_profile_neutrality_is_preserved()
-> Result<(), TestError> {
    for leaf in [
        include_bytes!("../../../vectors/issuer-trust/wrong-country.der").as_slice(),
        include_bytes!("../../../vectors/issuer-trust/wrong-state.der").as_slice(),
        include_bytes!("../../../vectors/issuer-trust/missing-state.der").as_slice(),
    ] {
        let status = Status::new(None);
        let error = resolve_ssi_issuer_path(
            &[leaf.to_vec()],
            configuration(ROOT, SIGNED)?,
            SIGNED,
            NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &status,
        )
        .err()
        .ok_or(TestError::Fixture)?;
        assert_eq!(error.reason(), IssuerTrustErrorReason::MdlPolicyRejected);
        assert!(
            resolve_ssi_issuer_path(
                &[leaf.to_vec()],
                configuration(ROOT, SIGNED)?,
                SIGNED,
                NOW,
                IssuerCertificateScope::GenericMdoc,
                &SsiCertificateSignatures,
                &status
            )
            .is_ok()
        );
    }
    Ok(())
}

struct Unavailable;
impl SignatureVerifier for Unavailable {
    fn verify_chain(
        &self,
        _chain: &X509Chain,
        _now: time::OffsetDateTime,
    ) -> Result<(), SignatureVerifyError> {
        Err(SignatureVerifyError::BackendFailure)
    }
}
#[test]
fn unavailable_crypto_received_roots_and_malformed_chains_fail_closed() -> Result<(), TestError> {
    let status = Status::new(None);
    let error = resolve_ssi_issuer_path(
        &[LEAF.to_vec()],
        configuration(ROOT, SIGNED)?,
        SIGNED,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &Unavailable,
        &status,
    )
    .err()
    .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason(), IssuerTrustErrorReason::PathIndeterminate);
    assert_eq!(status.calls.get(), 0);
    let error = resolve_ssi_issuer_path(
        &[LEAF.to_vec(), ROOT.to_vec()],
        configuration(ROOT, SIGNED)?,
        SIGNED,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &status,
    )
    .err()
    .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason(), IssuerTrustErrorReason::PresentedTrustAnchor);
    for chain in [
        vec![],
        vec![vec![]],
        vec![vec![0; 65537]],
        vec![LEAF.to_vec(); 11],
    ] {
        let error = resolve_ssi_issuer_path(
            &chain,
            configuration(ROOT, SIGNED)?,
            SIGNED,
            NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            &SsiCertificateSignatures,
            &status,
        )
        .err()
        .ok_or(TestError::Fixture)?;
        assert_eq!(error.reason(), IssuerTrustErrorReason::CertificateRejected);
    }
    Ok(())
}
