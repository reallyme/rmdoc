// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind configured anchors and SSI status to the two issuer verification times.
mod support;

use mdoc_trust::{
    CertificateDetailsError, DocumentSignerFieldsError, IssuerCertificateScope,
    IssuerStatusSources, IssuerTrustError, IssuerTrustErrorReason, IssuerTrustProvision,
    ResolvedIssuerPath, SsiCertificateSignatures, resolve_ssi_issuer_path,
    verify_mdl_document_signer_details, verify_mdl_document_signer_fields,
};
use ssi_revocation::{
    OcspPolicy, OcspStatusChecker, SoftFailMode, StatusCheckError, StatusChecker,
};
use ssi_trust::{MAX_TRUST_ROOTS, StatusRequirement, TrustSourceEvidence};
use ssi_x509::{X509Certificate, parse_cert_der};
use std::cell::Cell;
use support::{LEAF, NOW, ROOT, SIGNED, Status, TestError, configured};
use thiserror::Error;
use zeroize::Zeroizing;

const SOURCE: TrustSourceEvidence = TrustSourceEvidence {
    source_id: [1; 32],
    snapshot_id: [2; 32],
};

fn crl_status(crl: &dyn StatusChecker) -> IssuerStatusSources<'_> {
    IssuerStatusSources {
        crl: Some(crl),
        ocsp: None,
        ocsp_policy: OcspPolicy::default(),
        soft_fail: SoftFailMode::Strict,
    }
}

#[derive(Debug, Error)]
enum FieldTestError {
    #[error("synthetic provisioned issuer trust failed")]
    Trust(#[from] IssuerTrustError),
    #[error("synthetic provisioned signer fields failed")]
    Fields(#[from] DocumentSignerFieldsError),
    #[error("synthetic provisioned signer details failed")]
    Details(#[from] CertificateDetailsError),
}

fn provisioned_path(
    root: &[u8],
    leaf: &[u8],
    crl: &dyn StatusChecker,
) -> Result<ResolvedIssuerPath, IssuerTrustError> {
    let presented = Zeroizing::new(vec![leaf.to_vec()]);
    IssuerTrustProvision::mdl_from_iaca_der(&[root], SOURCE, crl_status(crl))?.with_presentation(
        NOW,
        |scope, status, path| {
            resolve_ssi_issuer_path(
                &presented,
                path.at_signing_time(NOW)?,
                NOW,
                NOW,
                scope,
                &SsiCertificateSignatures,
                status,
            )
        },
    )?
}

#[test]
fn mdl_preset_reaches_signer_field_and_original_detail_receipts_without_policy_repair()
-> Result<(), FieldTestError> {
    let root = include_bytes!("../../../vectors/certificate-details/root.der");
    for leaf in [
        include_bytes!("../../../vectors/certificate-details/signer-good.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-one-serial.der").as_slice(),
    ] {
        let status = Status::new(None);
        let (_, context) = provisioned_path(root, leaf, &status)?.into_key_and_context()?;
        let fields = verify_mdl_document_signer_fields(&context)?;
        let details = verify_mdl_document_signer_details(&fields)?;
        assert!(core::ptr::eq(fields.context(), &context));
        assert_eq!(details.projections().der(), leaf);
        assert_eq!(context.decision().evidence().source, Some(SOURCE));
        assert_eq!(status.calls.get(), 1);
        assert_eq!(status.seen_time.get(), NOW);
    }
    Ok(())
}

#[test]
fn mdl_preset_rejects_a_signed_zero_serial_before_certificate_status() -> Result<(), FieldTestError>
{
    let root = include_bytes!("../../../vectors/certificate-details/root.der");
    let leaf = include_bytes!("../../../vectors/certificate-details/signer-zero-serial.der");
    for outcome in [
        None,
        Some(StatusCheckError::Revoked),
        Some(StatusCheckError::Unavailable),
        Some(StatusCheckError::InvalidSignature),
    ] {
        let status = Status::new(outcome);
        assert_eq!(
            provisioned_path(root, leaf, &status)
                .err()
                .map(|error| error.reason()),
            Some(IssuerTrustErrorReason::PathRejected)
        );
        assert_eq!(status.calls.get(), 0);
    }
    Ok(())
}

#[test]
fn explicit_generic_configuration_keeps_the_callers_serial_policy() -> Result<(), TestError> {
    let root = include_bytes!("../../../vectors/certificate-details/root.der");
    let leaf = include_bytes!("../../../vectors/certificate-details/signer-zero-serial.der");
    for require_positive in [false, true] {
        let mut configuration = support::configuration(root, NOW)?;
        configuration.policy.require_positive_leaf_serial = require_positive;
        let status = Status::new(None);
        let provision = IssuerTrustProvision::new(
            configuration,
            IssuerCertificateScope::GenericMdoc,
            crl_status(&status),
        )?;
        let presented = Zeroizing::new(vec![leaf.to_vec()]);
        let result = provision.with_presentation(NOW, |scope, checker, path| {
            resolve_ssi_issuer_path(
                &presented,
                path.at_signing_time(NOW)?,
                NOW,
                NOW,
                scope,
                &SsiCertificateSignatures,
                checker,
            )
        })?;
        if require_positive {
            assert_eq!(
                result.err().map(|error| error.reason()),
                Some(IssuerTrustErrorReason::PathRejected)
            );
            assert_eq!(status.calls.get(), 0);
        } else {
            let (_, context) = result?.into_key_and_context()?;
            assert_eq!(context.scope(), IssuerCertificateScope::GenericMdoc);
            let leaf = context
                .decision()
                .chain()
                .and_then(|chain| chain.certs.first())
                .ok_or(TestError::Fixture)?;
            assert_eq!(leaf.serial, [0]);
            assert_eq!(status.calls.get(), 1);
            assert_eq!(status.seen_time.get(), NOW);
        }
    }
    Ok(())
}

#[test]
fn owned_anchors_retain_the_source_and_split_path_time_from_status_time() -> Result<(), TestError> {
    let crl = Status::new(None);
    let provision = IssuerTrustProvision::mdl_from_iaca_der(&[ROOT], SOURCE, crl_status(&crl))?;
    let path = provision.with_presentation(NOW, |scope, status, path| {
        assert_eq!(scope, IssuerCertificateScope::MobileDrivingLicence);
        resolve_ssi_issuer_path(
            &[LEAF.to_vec()],
            path.at_signing_time(SIGNED)?,
            SIGNED,
            NOW,
            scope,
            &SsiCertificateSignatures,
            status,
        )
    })??;
    let (_, evidence) = path.into_key_and_context()?;
    assert_eq!(crl.calls.get(), 1);
    assert_eq!(crl.seen_time.get(), NOW);
    assert_eq!(evidence.evaluated_at(), NOW);
    assert_eq!(
        i64::try_from(SIGNED),
        Ok(evidence.configuration().now.unix_timestamp())
    );
    assert_eq!(evidence.decision().evidence().source, Some(SOURCE));
    Ok(())
}

#[test]
fn rejects_invalid_inputs_before_using_status_providers() -> Result<(), TestError> {
    let crl = Status::new(None);
    for roots in [&[][..], &[ROOT; MAX_TRUST_ROOTS + 1]] {
        assert_eq!(
            IssuerTrustProvision::mdl_from_iaca_der(roots, SOURCE, crl_status(&crl))
                .err()
                .map(|error| error.reason()),
            Some(IssuerTrustErrorReason::ConfigurationRejected)
        );
    }
    assert_eq!(
        IssuerTrustProvision::mdl_from_iaca_der(&[b"invalid DER"], SOURCE, crl_status(&crl))
            .err()
            .map(|error| error.reason()),
        Some(IssuerTrustErrorReason::CertificateRejected)
    );

    let mut weakened = configured(SIGNED)?;
    weakened.evaluation.status_policy.leaf = StatusRequirement::Optional;
    assert_eq!(
        IssuerTrustProvision::new(
            weakened,
            IssuerCertificateScope::MobileDrivingLicence,
            crl_status(&crl)
        )
        .err()
        .map(|error| error.reason()),
        Some(IssuerTrustErrorReason::ConfigurationRejected)
    );

    let ocsp = Ocsp {
        result: None,
        seen: Cell::new(None),
    };
    for status in [
        IssuerStatusSources {
            crl: None,
            ..crl_status(&crl)
        },
        IssuerStatusSources {
            soft_fail: SoftFailMode::Fallback,
            ..crl_status(&crl)
        },
        IssuerStatusSources {
            ocsp: Some(&ocsp),
            ocsp_policy: OcspPolicy {
                require_next_update: false,
                max_age_secs: None,
                allowed_skew_secs: 0,
            },
            ..crl_status(&crl)
        },
    ] {
        assert_eq!(
            IssuerTrustProvision::mdl_from_iaca_der(&[ROOT], SOURCE, status)
                .err()
                .map(|error| error.reason()),
            Some(IssuerTrustErrorReason::StatusPolicyRejected)
        );
    }
    for now in [0, u64::MAX] {
        let provision = IssuerTrustProvision::mdl_from_iaca_der(&[ROOT], SOURCE, crl_status(&crl))?;
        assert_eq!(
            provision
                .with_presentation(now, |_, _, _| ())
                .err()
                .map(|error| error.reason()),
            Some(IssuerTrustErrorReason::InvalidTime)
        );
    }
    let provision = IssuerTrustProvision::mdl_from_iaca_der(&[ROOT], SOURCE, crl_status(&crl))?;
    let future = provision.with_presentation(NOW, |_, _, path| path.at_signing_time(NOW + 1))?;
    assert_eq!(
        future.err().map(|error| error.reason()),
        Some(IssuerTrustErrorReason::InvalidTime)
    );
    assert_eq!(crl.calls.get(), 0);
    assert_eq!(ocsp.seen.get(), None);
    Ok(())
}

struct Ocsp {
    result: Option<StatusCheckError>,
    seen: Cell<Option<(u64, OcspPolicy)>>,
}
impl OcspStatusChecker for Ocsp {
    fn check_with_policy(
        &self,
        _: &X509Certificate,
        now: u64,
        policy: OcspPolicy,
    ) -> Result<(), StatusCheckError> {
        self.seen.set(Some((now, policy)));
        self.result.map_or(Ok(()), Err)
    }
}

#[test]
fn composite_checks_exact_policy_and_never_ignores_authoritative_rejection() -> Result<(), TestError>
{
    let cert = parse_cert_der(LEAF)?;
    let policy = OcspPolicy {
        require_next_update: true,
        max_age_secs: Some(180),
        allowed_skew_secs: 0,
    };
    for (ocsp_error, crl_error, outcome, crl_calls) in [
        (
            None,
            Some(StatusCheckError::Revoked),
            Err(StatusCheckError::Revoked),
            1,
        ),
        (
            Some(StatusCheckError::InvalidSignature),
            None,
            Err(StatusCheckError::InvalidSignature),
            0,
        ),
        (
            Some(StatusCheckError::Expired),
            None,
            Err(StatusCheckError::Expired),
            0,
        ),
        (Some(StatusCheckError::Unavailable), None, Ok(()), 1),
    ] {
        let ocsp = Ocsp {
            result: ocsp_error,
            seen: Cell::new(None),
        };
        let crl = Status::new(crl_error);
        let provision = IssuerTrustProvision::mdl_from_iaca_der(
            &[ROOT],
            SOURCE,
            IssuerStatusSources {
                ocsp: Some(&ocsp),
                crl: Some(&crl),
                ocsp_policy: policy,
                soft_fail: SoftFailMode::FallbackOnUnavailable,
            },
        )?;
        let actual = provision.with_presentation(NOW, |_, status, _| {
            assert_eq!(
                status.check(&cert, SIGNED),
                Err(StatusCheckError::InvalidList)
            );
            status.check(&cert, NOW)
        })?;
        assert_eq!(actual, outcome);
        assert_eq!(ocsp.seen.get(), Some((NOW, policy)));
        assert_eq!(crl.calls.get(), crl_calls);
    }
    Ok(())
}
