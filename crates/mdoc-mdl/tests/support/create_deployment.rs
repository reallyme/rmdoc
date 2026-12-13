// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "deployment fixtures serve independent positive and negative test binaries"
)]

use crate::{fixture, support};
use codec_cbor::general::{
    EncodedCbor, Frame, LengthPolicy, Limits, MajorType, MapEntry, ValueRef, frame_exact,
};
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider, Sign1Suite};
use mdoc_mdl::{
    DeploymentError, DeploymentErrorReason, DeploymentStatusCwt, DeploymentStatusTransport,
    IssuerAuthorization, MdlDocument, ProfileErrorReason, ProfileKind, ProfilePurpose,
    SsiMdlDeployment, StatusAssurance, TrustedDeploymentSnapshot, UtcMdlPolicyClock,
    verify_mdl_profile,
};
use mdoc_trust::SsiCertificateSignatures;
use mdoc_verifier::prepare_ssi_issuer_input;
use rmdoc_proto::v1::{
    DeploymentAdministrativeStatus, DeploymentCredentialState, DeploymentIssuerQualification,
    DeploymentProfile, DeploymentStatusEndpoint, DeploymentTrustSnapshot,
};
use ssi_trust::TrustSourceEvidence;
use std::cell::Cell;
use zeroize::Zeroizing;

pub const NOW: u64 = fixture::NOW;
pub const SIGNED: u64 = 1_700_000_000;
pub const ROOT: &[u8] = include_bytes!("../../../../vectors/issuer-trust/deployment-root.der");
pub const LEAF: &[u8] = include_bytes!("../../../../vectors/issuer-trust/deployment-leaf-p256.der");
pub const SOURCE: TrustSourceEvidence = TrustSourceEvidence {
    source_id: [1; 32],
    snapshot_id: [2; 32],
};
pub const TRANSACTION: [u8; 32] = [3; 32];
pub const URI: &str = "https://status.example.test/list";
pub const SECOND_URI: &str = "https://status.example.test/identifier";

#[derive(Debug, thiserror::Error)]
pub enum TestError {
    #[error("synthetic fixture failed")]
    Fixture(#[from] support::TestError),
    #[error("synthetic deployment failed")]
    Deployment(#[from] DeploymentError),
    #[error("synthetic wire failed")]
    Wire(#[from] mdoc_core::ReaderError),
    #[error("synthetic codec failed")]
    Codec(#[from] codec_cbor::general::CborError),
    #[error("synthetic signature failed")]
    Cose(#[from] cose::CoseError),
    #[error("synthetic SSI signing failed")]
    Ssi(#[from] ssi_mdoc::MdocEnvelopeError),
    #[error("synthetic hash failed")]
    Crypto(#[from] mdoc_crypto::CryptoError),
    #[error("synthetic value missing")]
    Missing,
}

#[derive(Default)]
pub struct Transport {
    pub values: Vec<(&'static str, Zeroizing<Vec<u8>>)>,
    pub calls: Cell<u32>,
}
impl DeploymentStatusTransport for Transport {
    fn retrieve(
        &self,
        endpoint: &DeploymentStatusEndpoint,
        now: u64,
    ) -> Result<DeploymentStatusCwt, DeploymentError> {
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(DeploymentErrorReason::Resource)?,
        );
        if now != NOW {
            return Err(DeploymentErrorReason::Context.into());
        }
        let bytes = self
            .values
            .iter()
            .find_map(|(uri, bytes)| (*uri == endpoint.uri.as_str()).then_some(bytes))
            .ok_or(DeploymentErrorReason::Unavailable)?;
        DeploymentStatusCwt::copy_from_slice(bytes)
            .map_err(|_| DeploymentErrorReason::Resource.into())
    }
}
pub fn frame(bytes: &[u8]) -> Result<Frame<'_>, TestError> {
    Ok(frame_exact(
        bytes,
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?)
}
pub fn attached_payload(bytes: &[u8]) -> Result<&[u8], TestError> {
    let root = frame(bytes)?;
    let array = if root.header().major_type() == MajorType::Tag {
        root.children()?.next().ok_or(TestError::Missing)??
    } else {
        root
    };
    Ok(array
        .children()?
        .nth(2)
        .ok_or(TestError::Missing)??
        .as_bytes()?)
}
pub fn fingerprint(bytes: &[u8]) -> Result<Vec<u8>, TestError> {
    let response =
        UnverifiedDeviceResponse::parse::<65536>(bytes, IsoEncodingProfile::Edition2Draft)?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let payload = attached_payload(document.issuer_signed().unverified_issuer_auth_cbor())?;
    Ok(ReallyMeCrypto
        .digest(DigestAlgorithm::Sha256, payload)?
        .as_bytes()
        .to_vec())
}
pub fn credential(extra: &[(&str, &str, ValueRef<'_>)]) -> Result<EncodedCbor, TestError> {
    credential_with_certificate(extra, LEAF, Sign1Suite::Es256P256)
}
pub fn credential_with_certificate(
    extra: &[(&str, &str, ValueRef<'_>)],
    leaf: &[u8],
    suite: Sign1Suite,
) -> Result<EncodedCbor, TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    let encoded_values = extra
        .iter()
        .map(|(_, _, value)| support::encoded(value))
        .collect::<Result<Vec<_>, _>>()?;
    let frames = encoded_values
        .iter()
        .map(|value| frame(value.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut fields = vec![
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
    for ((namespace, name, _), value) in extra.iter().zip(&frames) {
        fields.push((*namespace, *name, ValueRef::Received(value)));
    }
    Ok(fixture::signed_response_for_issuer_suite(
        &fields,
        "2023-11-15T00:13:20Z",
        false,
        leaf,
        suite,
    )?)
}
pub fn snapshot(
    bytes: &[u8],
    profile: DeploymentProfile,
) -> Result<DeploymentTrustSnapshot, TestError> {
    let mut message = DeploymentTrustSnapshot::default();
    message.source_id = SOURCE.source_id.to_vec().into();
    message.snapshot_id = SOURCE.snapshot_id.to_vec().into();
    message.not_before = NOW - 1;
    message.observed_at = NOW;
    message.valid_until = NOW + 3600;
    message.status_max_age_seconds = 60;
    message.administrative_policy =
        rmdoc_proto::v1::DeploymentAdministrativePolicy::RequireCurrentRecord.into();
    message.issuers.push(DeploymentIssuerQualification {
        iaca_certificate_der: ROOT.to_vec().into(),
        profile: profile.into(),
        observed_at: NOW,
        not_before: NOW - 1,
        valid_until: NOW + 3600,
        country: "US".to_owned().into(),
        jurisdiction: "US-UT".to_owned().into(),
        ..Default::default()
    });
    message
        .administrative_status
        .push(DeploymentAdministrativeStatus {
            issuer_auth_payload_sha256: fingerprint(bytes)?.into(),
            issuer_certificate_sha256: ReallyMeCrypto
                .digest(DigestAlgorithm::Sha256, LEAF)?
                .as_bytes()
                .to_vec()
                .into(),
            iaca_certificate_sha256: ReallyMeCrypto
                .digest(DigestAlgorithm::Sha256, ROOT)?
                .as_bytes()
                .to_vec()
                .into(),
            state: DeploymentCredentialState::Active.into(),
            observed_at: NOW,
            valid_until: NOW + 3600,
        });
    Ok(message)
}
pub fn assess<T: DeploymentStatusTransport>(
    bytes: &[u8],
    message: DeploymentTrustSnapshot,
    profile: ProfileKind,
    purpose: ProfilePurpose<'_>,
    transport: &T,
) -> Result<Result<(IssuerAuthorization, StatusAssurance), ProfileErrorReason>, TestError> {
    assess_at(
        bytes,
        message,
        profile,
        purpose,
        transport,
        NOW,
        &TRANSACTION,
    )
}
#[allow(
    clippy::too_many_arguments,
    reason = "negative fixture cases independently vary each actual binding"
)]
pub fn assess_at<T: DeploymentStatusTransport>(
    bytes: &[u8],
    message: DeploymentTrustSnapshot,
    profile: ProfileKind,
    purpose: ProfilePurpose<'_>,
    transport: &T,
    now: u64,
    transaction: &[u8; 32],
) -> Result<Result<(IssuerAuthorization, StatusAssurance), ProfileErrorReason>, TestError> {
    let policy = fixture::policy(profile, purpose);
    assess_with_policy(bytes, message, &policy, transport, now, transaction)
}

pub fn assess_with_policy<T: DeploymentStatusTransport>(
    bytes: &[u8],
    message: DeploymentTrustSnapshot,
    policy: &mdoc_mdl::MdlProfilePolicy<'_>,
    transport: &T,
    now: u64,
    transaction: &[u8; 32],
) -> Result<Result<(IssuerAuthorization, StatusAssurance), ProfileErrorReason>, TestError> {
    let source = TrustedDeploymentSnapshot::from_trusted_source(message, SOURCE)?;
    let status = crate::certificate::Status::new(None);
    let deployment = SsiMdlDeployment::new(
        &source,
        transaction,
        transport,
        &SsiCertificateSignatures,
        &status,
    )?;
    let encoding = if policy.kind() == ProfileKind::Edition2Draft {
        IsoEncodingProfile::Edition2Draft
    } else {
        IsoEncodingProfile::Iso2021
    };
    let response = UnverifiedDeviceResponse::parse::<65536>(bytes, encoding)?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&document).map_err(support::TestError::from)?;
    let input = prepare_ssi_issuer_input(&document).map_err(support::TestError::from)?;
    let result = verify_mdl_profile(
        &mdl,
        &input,
        policy,
        &[
            Sign1Suite::Es256P256,
            Sign1Suite::Es384P384,
            Sign1Suite::Es512P521,
        ],
        &UtcMdlPolicyClock::new(now),
        &deployment,
        &deployment,
        &deployment,
    );
    Ok(result
        .map(|receipt| {
            (
                receipt.claims().issuer_profile().authorization(),
                receipt.status_assurance(),
            )
        })
        .map_err(|e| e.reason()))
}
pub fn rewrite_map(
    source: Frame<'_>,
    key: &str,
    replacement: Frame<'_>,
) -> Result<EncodedCbor, TestError> {
    let mut rows = Vec::new();
    let mut fields = source.children()?;
    let mut found = false;
    while let Some(name) = fields.next() {
        let name = name?;
        let value = fields.next().ok_or(TestError::Missing)??;
        if name.as_text()? == key {
            rows.push((name, frame(replacement.received_bytes())?));
            found = true;
        } else {
            rows.push((name, value));
        }
    }
    let mut entries = rows
        .iter()
        .map(|(k, v)| MapEntry::new(ValueRef::Received(k), ValueRef::Received(v)))
        .collect::<Vec<_>>();
    if !found {
        entries.push(MapEntry::new(
            ValueRef::Text(key),
            ValueRef::Received(&replacement),
        ));
    }
    Ok(support::encoded(&ValueRef::Map(&entries))?)
}
pub fn with_status(bytes: &[u8], status: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    use ssi_mdoc::{CoseX5ChainIssuerAuthSigner, IssuerAuthSigner};
    let response =
        UnverifiedDeviceResponse::parse::<65536>(bytes, IsoEncodingProfile::Edition2Draft)?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let payload = attached_payload(document.issuer_signed().unverified_issuer_auth_cbor())?;
    let mso = mdoc_core::UnverifiedMso::parse::<65536>(payload, IsoEncodingProfile::Edition2Draft)?;
    let status = support::encoded(status)?;
    let updated = rewrite_map(
        frame(mso.as_payload())?,
        "status",
        frame(status.as_bytes())?,
    )?;
    let wrapped = support::encoded(&ValueRef::Tag(24, &ValueRef::Bytes(updated.as_bytes())))?;
    let mut scalar = Zeroizing::new([0; 32]);
    *scalar.last_mut().ok_or(TestError::Missing)? = 2;
    let chain = vec![LEAF.to_vec()];
    let auth = CoseX5ChainIssuerAuthSigner {
        algorithm: cose::CoseSignatureAlgorithm::Es256,
        private_key: scalar.as_slice(),
        kid: None,
        x5chain_der: &chain,
    }
    .sign_issuer_auth(wrapped.as_bytes())?;
    let issuer = rewrite_map(
        frame(document.issuer_signed().as_encoded())?,
        "issuerAuth",
        frame(&auth)?,
    )?;
    let doc = rewrite_map(
        frame(document.as_encoded())?,
        "issuerSigned",
        frame(issuer.as_bytes())?,
    )?;
    let docs = support::encoded(&ValueRef::Array(&[ValueRef::Received(&frame(
        doc.as_bytes(),
    )?)]))?;
    rewrite_map(frame(bytes)?, "documents", frame(docs.as_bytes())?)
}
