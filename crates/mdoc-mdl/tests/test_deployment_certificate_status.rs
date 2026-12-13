// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reuse SSI's certificate-status composition at the operation's captured epoch.
use mdoc_mdl::{DeploymentErrorReason, SsiDeploymentCertificateStatus};
use mdoc_trust::IssuerStatusSources;
use ssi_revocation::{
    OcspPolicy, OcspStatusChecker, SoftFailMode, StatusCheckError, StatusChecker,
};
use ssi_x509::{X509Certificate, parse_cert_der};
use std::cell::Cell;

struct Status {
    result: Result<(), StatusCheckError>,
    epoch: Cell<u64>,
}
impl StatusChecker for Status {
    fn check(&self, _: &X509Certificate, now: u64) -> Result<(), StatusCheckError> {
        self.epoch.set(now);
        self.result
    }
}
impl OcspStatusChecker for Status {
    fn check_with_policy(
        &self,
        _: &X509Certificate,
        now: u64,
        _: OcspPolicy,
    ) -> Result<(), StatusCheckError> {
        self.epoch.set(now);
        self.result
    }
}
#[test]
fn source_composition_uses_the_actual_epoch_and_preserves_terminal_failure()
-> Result<(), mdoc_mdl::DeploymentError> {
    let certificate = parse_cert_der(include_bytes!(
        "../../../vectors/issuer-trust/deployment-leaf-p256.der"
    ))
    .map_err(|_| DeploymentErrorReason::Certificate)?;
    for (ocsp, crl, mode, expected) in [
        (Ok(()), Ok(()), SoftFailMode::Strict, Ok(())),
        (
            Ok(()),
            Err(StatusCheckError::Revoked),
            SoftFailMode::Strict,
            Err(StatusCheckError::Revoked),
        ),
        (
            Ok(()),
            Err(StatusCheckError::Suspended),
            SoftFailMode::Strict,
            Err(StatusCheckError::Suspended),
        ),
        (
            Err(StatusCheckError::Unavailable),
            Ok(()),
            SoftFailMode::FallbackOnUnavailable,
            Ok(()),
        ),
        (
            Err(StatusCheckError::InvalidSignature),
            Ok(()),
            SoftFailMode::FallbackOnUnavailable,
            Err(StatusCheckError::InvalidSignature),
        ),
        (
            Err(StatusCheckError::Unavailable),
            Ok(()),
            SoftFailMode::Strict,
            Err(StatusCheckError::Unavailable),
        ),
    ] {
        let ocsp = Status {
            result: ocsp,
            epoch: Cell::new(0),
        };
        let crl = Status {
            result: crl,
            epoch: Cell::new(0),
        };
        let service = SsiDeploymentCertificateStatus::new(IssuerStatusSources {
            ocsp: Some(&ocsp),
            crl: Some(&crl),
            ocsp_policy: OcspPolicy::default(),
            soft_fail: mode,
        })?;
        for now in [1_700_000_001, 1_700_000_031] {
            assert_eq!(service.check(&certificate, now), expected);
            assert_eq!(ocsp.epoch.get(), now);
        }
    }
    Ok(())
}
#[test]
fn absent_sources_unsafe_soft_fail_and_unbounded_ocsp_freshness_are_rejected() {
    let source = Status {
        result: Ok(()),
        epoch: Cell::new(0),
    };
    for case in 0..3 {
        let mut policy = OcspPolicy::default();
        if case == 2 {
            policy.require_next_update = false;
            policy.max_age_secs = None;
        }
        let service = SsiDeploymentCertificateStatus::new(IssuerStatusSources {
            ocsp: (case != 0).then_some(&source as &dyn OcspStatusChecker),
            crl: None,
            ocsp_policy: policy,
            soft_fail: if case == 1 {
                SoftFailMode::Fallback
            } else {
                SoftFailMode::Strict
            },
        });
        assert_eq!(
            service.err().map(|error| error.reason()),
            Some(DeploymentErrorReason::Configuration)
        );
    }
}
