// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Session transcript validation and authenticated remote response verification.
#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "support/create_signed_device.rs"]
mod signed;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;

use codec_cbor::general::ValueRef;
use fixture::{Grant, Mode, TestError, fixture, wire};
use mdoc_core::{
    ExpectedRemoteTranscript, IsoEncodingProfile, RemotePresentationProfile,
    UnverifiedDeviceResponse, encode_remote_device_authentication,
};
use mdoc_crypto::{ReallyMeCrypto, Sign1Limits, Sign1Suite};
use mdoc_trust::{IssuerCertificateScope, SsiCertificateSignatures};
use mdoc_verifier::{
    DeviceSignatureVerification, IssuerVerification, VerificationErrorReason,
    with_verified_remote_document,
};

const PROFILE: IsoEncodingProfile = IsoEncodingProfile::Iso2021;

#[test]
fn verifies_expected_remote_transcript_and_rejects_changed_binding() -> Result<(), TestError> {
    for (label, variant) in [
        ("", RemotePresentationProfile::IsoOid4vp),
        ("dcapi", RemotePresentationProfile::IsoDigitalCredentials),
        (
            "OpenID4VPHandover",
            RemotePresentationProfile::OpenId4VpRedirect,
        ),
        (
            "OpenID4VPDCAPIHandover",
            RemotePresentationProfile::OpenId4VpDigitalCredentials,
        ),
    ] {
        let binding = transcript(variant, label, &[1; 32])?;
        let expected = ExpectedRemoteTranscript::parse(binding.as_bytes(), variant, PROFILE)?;
        assert_eq!(expected.as_encoded(), binding.as_bytes());
        let alternate = transcript(variant, label, &[2; 32])?;
        let replacement = ExpectedRemoteTranscript::parse(alternate.as_bytes(), variant, PROFILE)?;
        let short_hash = transcript(variant, label, &[1; 31])?;
        assert!(ExpectedRemoteTranscript::parse(short_hash.as_bytes(), variant, PROFILE).is_err());
        let base = fixture(Mode::Common, Grant::Absent, None)?;
        let root = UnverifiedDeviceResponse::parse::<65536>(base.response.as_bytes(), PROFILE)?;
        let doc = root.document_at(0)?.ok_or(TestError::Fixture)?;
        let payload = encode_remote_device_authentication::<65536>(&doc, &expected)?;
        let proof = signed::signatures::sign(payload.as_bytes(), 1, &[], false)?;
        let rebuilt = signed::replace(
            root.as_encoded(),
            doc.device_signed().namespaces().as_encoded(),
            &proof,
            "deviceSignature",
        )?;
        let signed = UnverifiedDeviceResponse::parse::<65536>(rebuilt.as_bytes(), PROFILE)?;
        let doc = signed.document_at(0)?.ok_or(TestError::Fixture)?;
        let status = trust::Status::new(None);
        let policy = || DeviceSignatureVerification {
            issuer: IssuerVerification {
                now: trust::NOW,
                scope: IssuerCertificateScope::MobileDrivingLicence,
                certificate_signatures: &SsiCertificateSignatures,
                certificate_status: &status,
            },
            device_suites: &[Sign1Suite::Es256P256],
            device_limits: Sign1Limits::default(),
        };
        let count = with_verified_remote_document(
            &doc,
            &expected,
            &ReallyMeCrypto,
            policy(),
            trust::profiled,
            |content| content.issuer_integrity().matched_item_count(),
        )?;
        assert!(count > 0);
        let called = std::cell::Cell::new(false);
        let incomplete_profile = with_verified_remote_document(
            &doc,
            &expected,
            &ReallyMeCrypto,
            policy(),
            |signed| {
                let mut config = trust::configured(signed)?;
                config.policy.require_positive_leaf_serial = true;
                Ok(config)
            },
            |_| {
                called.set(true);
            },
        );
        assert_eq!(
            incomplete_profile.err().map(|error| error.reason()),
            Some(VerificationErrorReason::IssuerCertificateProfile(
                mdoc_trust::CertificateProfileErrorReason::Iaca(
                    mdoc_trust::IacaProfileErrorReason::Details(
                        mdoc_trust::CertificateDetailsErrorReason::IssuerContactMissing,
                    ),
                )
                .into(),
            ))
        );
        assert!(!called.get());
        let mut generic = policy();
        generic.issuer.scope = IssuerCertificateScope::GenericMdoc;
        with_verified_remote_document(
            &doc,
            &expected,
            &ReallyMeCrypto,
            generic,
            trust::configured,
            |_| {
                called.set(true);
            },
        )?;
        assert!(called.get());
        let rejected = with_verified_remote_document(
            &doc,
            &replacement,
            &ReallyMeCrypto,
            policy(),
            trust::profiled,
            |_| (),
        );
        assert!(
            matches!(rejected, Err(error) if matches!(error.reason(), VerificationErrorReason::DeviceSignature(_)))
        );
    }
    Ok(())
}

#[test]
fn iso_oid4vp_requires_both_hashes_and_nonce() -> Result<(), TestError> {
    let labelled = labelled("OpenID4VPHandover", &[0; 32])?;
    let legacy = RemotePresentationProfile::IsoOid4vp;
    assert!(ExpectedRemoteTranscript::parse(labelled.as_bytes(), legacy, PROFILE).is_err());
    let legacy_fields = [
        ValueRef::Bytes(&[1; 32]),
        ValueRef::Bytes(&[2; 32]),
        ValueRef::Text("fixture-nonce"),
    ];
    let legacy_value = wire::encoded(&ValueRef::Array(&[
        ValueRef::Null,
        ValueRef::Null,
        ValueRef::Array(&legacy_fields),
    ]))?;
    assert!(ExpectedRemoteTranscript::parse(legacy_value.as_bytes(), legacy, PROFILE).is_ok());
    assert!(
        ExpectedRemoteTranscript::parse(
            legacy_value.as_bytes(),
            RemotePresentationProfile::OpenId4VpRedirect,
            PROFILE,
        )
        .is_err()
    );
    Ok(())
}

fn labelled(label: &str, digest: &[u8]) -> Result<codec_cbor::general::EncodedCbor, TestError> {
    let handover = [ValueRef::Text(label), ValueRef::Bytes(digest)];
    Ok(wire::encoded(&ValueRef::Array(&[
        ValueRef::Null,
        ValueRef::Null,
        ValueRef::Array(&handover),
    ]))?)
}

fn transcript(
    profile: RemotePresentationProfile,
    label: &str,
    digest: &[u8],
) -> Result<codec_cbor::general::EncodedCbor, TestError> {
    if profile != RemotePresentationProfile::IsoOid4vp {
        return labelled(label, digest);
    }
    // Part 7:2025 B.4.4 uses two independently committed inputs and a nonce.
    // Exercise actual issuer/device verification for this shape as well as the
    // labelled profiles; accepting its envelope alone does not authenticate it.
    let handover = [
        ValueRef::Bytes(digest),
        ValueRef::Bytes(&[3; 32]),
        ValueRef::Text("fixture-nonce"),
    ];
    Ok(wire::encoded(&ValueRef::Array(&[
        ValueRef::Null,
        ValueRef::Null,
        ValueRef::Array(&handover),
    ]))?)
}
