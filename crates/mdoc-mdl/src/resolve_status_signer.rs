// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DeploymentError, DeploymentErrorReason as Reason, DeploymentStatusTransport, SsiMdlDeployment,
};
use rmdoc_proto::v1::{DeploymentStatusEndpoint, DeploymentStatusSignature as Signature};
use ssi_trust::{CertificateStatusPolicy, StatusRequirement, TrustConfig, TrustEvaluationContext};
use ssi_x509::policy::{TrustAnchorRequirement, X509Policy};
use ssi_x509::{ExtendedKeyUsagePurpose, PublicKeyProfile, parse_cert_der};
use time::OffsetDateTime;
use zeroize::Zeroizing;

impl<T: DeploymentStatusTransport> SsiMdlDeployment<'_, T> {
    pub(crate) fn status_signer(
        &self,
        presented: &[Vec<u8>],
        anchor_der: &[u8],
        endpoint: &DeploymentStatusEndpoint,
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, DeploymentError> {
        if presented.is_empty() || presented.len() > ssi_x509::MAX_X509_CHAIN_CERTIFICATES {
            return Err(Reason::Certificate.into());
        }
        let instant = i64::try_from(now)
            .ok()
            .and_then(|n| OffsetDateTime::from_unix_timestamp(n).ok())
            .ok_or(Reason::Freshness)?;
        let anchor = parse_cert_der(anchor_der).map_err(|_| Reason::Certificate)?;
        if instant < anchor.not_before || instant > anchor.not_after {
            return Err(Reason::Certificate.into());
        }
        let mut roots = Vec::new();
        roots.try_reserve_exact(1).map_err(|_| Reason::Resource)?;
        roots.push(anchor);
        let configuration = TrustConfig {
            trust_roots: roots,
            now: instant,
            policy: X509Policy {
                require_leaf_digital_signature: true,
                require_positive_leaf_serial: true,
                trust_anchor_requirement: TrustAnchorRequirement::Rfc5280Ca,
                ..X509Policy::default()
            },
            link_policy: Default::default(),
            evaluation: TrustEvaluationContext {
                source: Some(self.snapshot.source),
                status_policy: CertificateStatusPolicy {
                    leaf: StatusRequirement::Required,
                    intermediates: StatusRequirement::Required,
                    trust_anchor: StatusRequirement::Exempt,
                },
                ..TrustEvaluationContext::default()
            },
            direct_trust: Vec::new(),
        };
        // Reuse the reader's SSI path/status/key adapter. The list scope alone
        // permits an absent EKU and an already configured trust point in x5chain.
        let resolved = mdoc_trust::resolve_ssi_issuer_path(
            presented,
            configuration,
            now,
            now,
            mdoc_trust::IssuerCertificateScope::MsoRevocationListSigner,
            self.signatures,
            self.certificate_status,
        )
        .map_err(|_| Reason::Certificate)?;
        let (key, context) = resolved
            .into_key_and_context()
            .map_err(|_| Reason::Context)?;
        let decision = context.decision();
        let chain = decision.chain().ok_or(Reason::Context)?;
        let leaf = chain.certs.first().ok_or(Reason::Context)?;
        let root = chain.certs.last().ok_or(Reason::Context)?;
        if chain.certs.len() < 2
            || root.der.as_slice() != anchor_der
            || leaf.der.as_slice() != presented.first().ok_or(Reason::Context)?.as_slice()
            || decision.evidence().source != Some(self.snapshot.source)
            || decision.evidence().evaluated_at != instant
        {
            return Err(Reason::Context.into());
        }
        // DIS 12.3.6.3 leaves status-signing EKU optional and its OID TBD.
        // Provision actual adopted OIDs explicitly. A shared IACA alone never
        // selects a document-signing or TLS purpose for this separate role.
        for usage in &leaf.profile.extended_key_usage {
            let ExtendedKeyUsagePurpose::Other(oid) = usage else {
                return Err(Reason::Certificate.into());
            };
            if !endpoint
                .allowed_extended_key_usage_oids
                .iter()
                .any(|allowed| allowed.as_str() == oid.as_str())
            {
                return Err(Reason::Certificate.into());
            }
        }
        let PublicKeyProfile::Ec {
            curve: Some(curve), ..
        } = &leaf.profile.public_key
        else {
            return Err(Reason::Certificate.into());
        };
        let expected = match endpoint.signature.as_known() {
            Some(Signature::Es256P256) => "1.2.840.10045.3.1.7",
            Some(Signature::Es384P384) => "1.3.132.0.34",
            Some(Signature::Es512P521) => "1.3.132.0.35",
            _ => return Err(Reason::Configuration.into()),
        };
        if curve.as_str() != expected {
            return Err(Reason::Certificate.into());
        }
        Ok(key)
    }
}
