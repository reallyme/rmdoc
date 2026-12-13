// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "shared signed fixtures and providers serve separate policy test binaries"
)]
use crate::support::{TestError, encoded};
use codec_cbor::general::{EncodedCbor, LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};
use mdoc_core::{IsoEncodingProfile, ProximityHandoverMethod, UnverifiedProximityTranscript};
use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider};
use mdoc_mdl::{
    ApprovedMdlIssuer, AuthenticatedMdlClaims, CredentialStatusEvidence, EvidenceWindow,
    FederalAcceptanceBasis, IssuerAuthorization, MDL_DOCUMENT_TYPE, MdlCredentialStatusProvider,
    MdlIssuerSubject, MdlIssuerTrustProvider, ProfileKind, ProfileTrustErrorReason,
};
use ssi_mdoc::MdocCertificatePathValidation;
pub const NOW: u64 = 1_700_000_001;
/// Synthetic ES256 document signer whose key is the P-256 test scalar 2.
pub const LEAF: &[u8] = include_bytes!("../../../../vectors/issuer-trust/leaf.der");
/// Uncompressed public key of [`LEAF`].
pub const PUBLIC: [u8; 65] = hex_literal::hex!(
    "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
);
#[derive(Clone, Copy)]
pub enum SubjectDisclosure {
    All,
    CountryOnly,
    JurisdictionOnly,
    Neither,
}
impl SubjectDisclosure {
    fn includes(self, name: &str) -> bool {
        match name {
            "issuing_country" => matches!(self, Self::All | Self::CountryOnly),
            "issuing_jurisdiction" => matches!(self, Self::All | Self::JurisdictionOnly),
            _ => true,
        }
    }
}
pub fn signed_response(
    fields: &[(&str, &str, ValueRef<'_>)],
    until: &str,
    tamper: bool,
) -> Result<EncodedCbor, TestError> {
    signed_response_with_certificate(
        fields,
        until,
        tamper,
        vec![LEAF.to_vec()],
        None,
        SubjectDisclosure::All,
    )
}
pub fn signed_response_with_certificate(
    fields: &[(&str, &str, ValueRef<'_>)],
    until: &str,
    tamper: bool,
    certificates: Vec<Vec<u8>>,
    device_jurisdiction: Option<&str>,
    disclosure: SubjectDisclosure,
) -> Result<EncodedCbor, TestError> {
    signed_response_with_suite(
        fields,
        until,
        tamper,
        certificates,
        device_jurisdiction,
        disclosure,
        mdoc_crypto::Sign1Suite::Es256P256,
    )
}

pub fn signed_response_for_issuer_suite(
    fields: &[(&str, &str, ValueRef<'_>)],
    until: &str,
    tamper: bool,
    certificate: &[u8],
    suite: mdoc_crypto::Sign1Suite,
) -> Result<EncodedCbor, TestError> {
    signed_response_with_suite(
        fields,
        until,
        tamper,
        vec![certificate.to_vec()],
        None,
        SubjectDisclosure::All,
        suite,
    )
}

fn signed_response_with_suite(
    fields: &[(&str, &str, ValueRef<'_>)],
    until: &str,
    tamper: bool,
    certificates: Vec<Vec<u8>>,
    device_jurisdiction: Option<&str>,
    disclosure: SubjectDisclosure,
    suite: mdoc_crypto::Sign1Suite,
) -> Result<EncodedCbor, TestError> {
    let mut items = Vec::new();
    for (index, (_, name, value)) in fields.iter().enumerate() {
        let value = encoded(value)?;
        let value = frame_exact(
            value.as_bytes(),
            Limits::default(),
            LengthPolicy::DefiniteOnly,
        )?;
        let id = u64::try_from(index).map_err(|_| TestError::Missing)?;
        let item = encoded(&ValueRef::Map(&[
            MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(id)),
            MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
            MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(name)),
            MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Received(&value)),
        ]))?;
        let bytes = ValueRef::Bytes(item.as_bytes());
        items.push(encoded(&ValueRef::Tag(24, &bytes))?);
    }
    let hashes = items
        .iter()
        .map(|item| ReallyMeCrypto.digest(DigestAlgorithm::Sha256, item.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let frames = items
        .iter()
        .map(|item| {
            frame_exact(
                item.as_bytes(),
                Limits::default(),
                LengthPolicy::DefiniteOnly,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut namespaces = Vec::new();
    for (namespace, _, _) in fields {
        if !namespaces.contains(namespace) {
            namespaces.push(*namespace);
        }
    }
    let digests = namespaces
        .iter()
        .map(|namespace| {
            fields
                .iter()
                .zip(&hashes)
                .enumerate()
                .filter(|(_, ((candidate, _, _), _))| candidate == namespace)
                .map(|(index, (_, hash))| {
                    Ok(MapEntry::new(
                        ValueRef::Unsigned(u64::try_from(index).map_err(|_| TestError::Missing)?),
                        ValueRef::Bytes(hash.as_bytes()),
                    ))
                })
                .collect::<Result<Vec<_>, TestError>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let digest_namespaces = namespaces
        .iter()
        .zip(&digests)
        .map(|(namespace, values)| MapEntry::new(ValueRef::Text(namespace), ValueRef::Map(values)))
        .collect::<Vec<_>>();
    let transcript = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        IsoEncodingProfile::Iso2021,
    )?;
    let key = frame_exact(
        transcript.reader_key().unverified_key_cbor(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let signed = ValueRef::Text("2023-11-14T22:13:20Z");
    let until = ValueRef::Text(until);
    let validity = [
        MapEntry::new(ValueRef::Text("signed"), ValueRef::Tag(0, &signed)),
        MapEntry::new(ValueRef::Text("validFrom"), ValueRef::Tag(0, &signed)),
        MapEntry::new(ValueRef::Text("validUntil"), ValueRef::Tag(0, &until)),
    ];
    let granted_namespaces = [ValueRef::Text(mdoc_mdl::ISO_MDL_NAMESPACE)];
    let key_authorizations = [MapEntry::new(
        ValueRef::Text("nameSpaces"),
        ValueRef::Array(&granted_namespaces),
    )];
    let mut key_info = vec![MapEntry::new(
        ValueRef::Text("deviceKey"),
        ValueRef::Received(&key),
    )];
    if device_jurisdiction.is_some() {
        key_info.push(MapEntry::new(
            ValueRef::Text("keyAuthorizations"),
            ValueRef::Map(&key_authorizations),
        ));
    }
    let mso = encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("digestAlgorithm"), ValueRef::Text("SHA-256")),
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(MDL_DOCUMENT_TYPE)),
        MapEntry::new(
            ValueRef::Text("valueDigests"),
            ValueRef::Map(&digest_namespaces),
        ),
        MapEntry::new(ValueRef::Text("deviceKeyInfo"), ValueRef::Map(&key_info)),
        MapEntry::new(ValueRef::Text("validityInfo"), ValueRef::Map(&validity)),
    ]))?;
    let bytes = ValueRef::Bytes(mso.as_bytes());
    let mso = encoded(&ValueRef::Tag(24, &bytes))?;
    let auth = {
        use ssi_mdoc::{CoseX5ChainIssuerAuthSigner, IssuerAuthSigner};
        let (algorithm, width) = match suite {
            mdoc_crypto::Sign1Suite::Es256P256 => (cose::CoseSignatureAlgorithm::Es256, 32),
            mdoc_crypto::Sign1Suite::Es384P384 => (cose::CoseSignatureAlgorithm::Es384, 48),
            mdoc_crypto::Sign1Suite::Es512P521 => (cose::CoseSignatureAlgorithm::Es512, 66),
            _ => return Err(TestError::Missing),
        };
        let mut secret = zeroize::Zeroizing::new(vec![0; width]);
        *secret.last_mut().ok_or(TestError::Missing)? = 2;
        zeroize::Zeroizing::new(
            CoseX5ChainIssuerAuthSigner {
                algorithm,
                private_key: &secret,
                kid: None,
                x5chain_der: &certificates,
            }
            .sign_issuer_auth(mso.as_bytes())?,
        )
    };
    let auth = frame_exact(&auth, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let altered;
    let altered_frame;
    let tampered = if tamper {
        altered = encoded(&ValueRef::Map(&[
            MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(0)),
            MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
            MapEntry::new(
                ValueRef::Text("elementIdentifier"),
                ValueRef::Text(fields.first().ok_or(TestError::Missing)?.1),
            ),
            MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Bool(false)),
        ]))?;
        let bytes = ValueRef::Bytes(altered.as_bytes());
        let item = encoded(&ValueRef::Tag(24, &bytes))?;
        // Keep this protected owner alive while framing the changed item.
        altered_frame = item;
        Some(frame_exact(
            altered_frame.as_bytes(),
            Limits::default(),
            LengthPolicy::DefiniteOnly,
        )?)
    } else {
        None
    };
    let values = namespaces
        .iter()
        .map(|namespace| {
            fields
                .iter()
                .zip(&frames)
                .enumerate()
                .filter(|(_, ((candidate, _, _), _))| candidate == namespace)
                .filter(|(_, ((_, name, _), _))| disclosure.includes(name))
                .map(|(index, (_, frame))| {
                    ValueRef::Received(if index == 0 {
                        tampered.as_ref().unwrap_or(frame)
                    } else {
                        frame
                    })
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let ns = namespaces
        .iter()
        .zip(&values)
        .filter(|(_, values)| !values.is_empty())
        .map(|(name, values)| MapEntry::new(ValueRef::Text(name), ValueRef::Array(values)))
        .collect::<Vec<_>>();
    let issuer = [
        MapEntry::new(ValueRef::Text("issuerAuth"), ValueRef::Received(&auth)),
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Map(&ns)),
    ];
    let device_value = [MapEntry::new(
        ValueRef::Text("issuing_jurisdiction"),
        ValueRef::Text(device_jurisdiction.unwrap_or("US-CA")),
    )];
    let device_namespace = [MapEntry::new(
        ValueRef::Text(mdoc_mdl::ISO_MDL_NAMESPACE),
        ValueRef::Map(&device_value),
    )];
    let device_namespaces = encoded(&ValueRef::Map(if device_jurisdiction.is_some() {
        &device_namespace
    } else {
        &[]
    }))?;
    let empty = ValueRef::Bytes(device_namespaces.as_bytes());
    let device_auth = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Array(&[]),
    )];
    let device = [
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Tag(24, &empty)),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&device_auth)),
    ];
    let doc = [
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(MDL_DOCUMENT_TYPE)),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Map(&issuer)),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&device)),
    ];
    encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(
            ValueRef::Text("documents"),
            ValueRef::Array(&[ValueRef::Map(&doc)]),
        ),
    ]))
}
/// Fake PKI provider isolates the policy/signature contract. It does not claim
/// certificate conformance: the synthetic chain is not a real X.509 certificate.
pub struct Trust<'a> {
    pub country: &'a str,
    pub jurisdiction: Option<&'a str>,
    pub certificate_jurisdiction: Option<&'a str>,
    pub authorization: IssuerAuthorization,
    pub observed: u64,
    pub not_before: u64,
    pub until: u64,
    pub reject: bool,
    pub wrong_key: bool,
}
impl Default for Trust<'_> {
    fn default() -> Self {
        Self {
            country: "US",
            jurisdiction: Some("US-CA"),
            certificate_jurisdiction: None,
            authorization: IssuerAuthorization::UsRealId {
                basis: FederalAcceptanceBasis::TsaWaiver,
            },
            observed: NOW,
            not_before: NOW - 1,
            until: NOW + 3600,
            reject: false,
            wrong_key: false,
        }
    }
}
impl MdlIssuerTrustProvider for Trust<'_> {
    fn validate_issuer(
        &self,
        chain: &[Vec<u8>],
        signed: u64,
        now: u64,
        _profile: ProfileKind,
    ) -> Result<ApprovedMdlIssuer, ProfileTrustErrorReason> {
        if self.reject {
            return Err(ProfileTrustErrorReason::Untrusted);
        }
        if chain != [LEAF.to_vec()] || signed != 1_700_000_000 || now != NOW {
            return Err(ProfileTrustErrorReason::Contract);
        }
        let public = if self.wrong_key {
            vec![0; 65]
        } else {
            PUBLIC.to_vec()
        };
        let path = MdocCertificatePathValidation {
            public_key: public.into(),
            not_before_unix: 1_600_000_000,
            not_after_unix: 1_900_000_000,
            iaca_not_before_unix: 1_600_000_000,
            iaca_not_after_unix: 1_900_000_000,
        };
        let subject = MdlIssuerSubject::new(
            self.country,
            self.certificate_jurisdiction.or(self.jurisdiction),
            self.jurisdiction,
        )
        .map_err(|_| ProfileTrustErrorReason::Contract)?;
        let window = EvidenceWindow::new(self.not_before, self.observed, self.until)
            .map_err(|_| ProfileTrustErrorReason::Contract)?;
        ApprovedMdlIssuer::new(path, subject, self.authorization, window)
            .map_err(|_| ProfileTrustErrorReason::Contract)
    }
}
#[derive(Clone, Copy)]
pub enum Status {
    Good,
    Unknown,
    Revoked,
    Stale,
    Future,
}
impl MdlCredentialStatusProvider for Status {
    fn credential_status(
        &self,
        claims: &AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<CredentialStatusEvidence, ProfileTrustErrorReason> {
        if claims.authenticated_mso().doc_type != MDL_DOCUMENT_TYPE {
            return Err(ProfileTrustErrorReason::Contract);
        }
        match self {
            Self::Unknown => Ok(CredentialStatusEvidence::unknown()),
            Self::Revoked => Ok(CredentialStatusEvidence::revoked()),
            Self::Good | Self::Stale | Self::Future => {
                let observed = match self {
                    Self::Stale => now - 1000,
                    Self::Future => now + 1,
                    _ => now,
                };
                Ok(CredentialStatusEvidence::good(
                    EvidenceWindow::new(now - 2000, observed, now + 1000)
                        .map_err(|_| ProfileTrustErrorReason::Contract)?,
                ))
            }
        }
    }
}
pub fn assess(
    bytes: &[u8],
    policy: &mdoc_mdl::MdlProfilePolicy<'_>,
    trust: &impl MdlIssuerTrustProvider,
    status: &impl MdlCredentialStatusProvider,
    rules: &impl mdoc_mdl::MdlDrivingConstraintPolicy,
) -> Result<(mdoc_mdl::StatusAssurance, Option<mdoc_mdl::AgeConclusion>), TestError> {
    let root = mdoc_core::UnverifiedDeviceResponse::parse::<65536>(
        bytes,
        if policy.kind() == ProfileKind::Edition2Draft {
            IsoEncodingProfile::Edition2Draft
        } else {
            IsoEncodingProfile::Iso2021
        },
    )?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = mdoc_mdl::MdlDocument::parse(&doc)?;
    let input = mdoc_verifier::prepare_ssi_issuer_input(&doc)?;
    let receipt = mdoc_mdl::verify_mdl_profile(
        &mdl,
        &input,
        policy,
        &[mdoc_crypto::Sign1Suite::Es256P256],
        &mdoc_mdl::UtcMdlPolicyClock::new(NOW),
        trust,
        status,
        rules,
    )?;
    Ok((receipt.status_assurance(), receipt.age_conclusion()))
}
pub fn policy(
    kind: ProfileKind,
    purpose: mdoc_mdl::ProfilePurpose<'_>,
) -> mdoc_mdl::MdlProfilePolicy<'_> {
    mdoc_mdl::MdlProfilePolicy::new(
        kind,
        purpose,
        60,
        mdoc_mdl::CredentialFreshnessPolicy::RequireStatus {
            max_age_seconds: 60,
        },
    )
}
pub fn reason<T>(result: Result<T, TestError>) -> Option<mdoc_mdl::ProfileErrorReason> {
    let error = result.err();
    assert!(
        error.is_none() || matches!(error, Some(TestError::Profile(_))),
        "unexpected fixture failure: {error:?}"
    );
    match error {
        Some(TestError::Profile(error)) => Some(error.reason()),
        _ => None,
    }
}
