// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real issuer/device signatures over actual MSO, grants, document and transcript.
#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "support/create_signed_device.rs"]
mod signed;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;
use fixture::{Grant, TestError};
use mdoc_core::{
    IsoEncodingProfile, ProximityHandoverMethod, UnverifiedDeviceResponse,
    UnverifiedProximityTranscript, encode_proximity_device_authentication,
};
use mdoc_crypto::{
    CryptoErrorReason, ReallyMeCrypto, Sign1ErrorReason, Sign1Evidence, Sign1Limits, Sign1Suite,
};
use mdoc_trust::{IssuerCertificateScope, SsiCertificateSignatures, SsiIssuerTrustContext};
use mdoc_verifier::{
    DeviceSignatureErrorReason as Reason, SsiDeviceSignature, SsiMsoContentBindings,
    VerificationErrorReason, authenticate_ssi_issuer_with_trust, bind_ssi_authenticated_mso,
    prepare_ssi_issuer_input, verify_ssi_device_signature, verify_ssi_mso_content_bindings,
};
const SUITES: &[Sign1Suite] = &[Sign1Suite::Es256P256];
static_assertions::assert_impl_all!(SsiDeviceSignature<'static,SsiIssuerTrustContext,mdoc_crypto::VerifiedSign1<'static>>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(SsiDeviceSignature<'static,SsiIssuerTrustContext,mdoc_crypto::VerifiedSign1<'static>>:Clone,Copy,core::fmt::Display);
fn with_content(
    bytes: &[u8],
    profile: IsoEncodingProfile,
    run: impl for<'a> FnOnce(
        &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
    ) -> Result<(), TestError>,
) -> Result<(), TestError> {
    let root = UnverifiedDeviceResponse::parse::<65536>(bytes, profile)?;
    let doc = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let input = prepare_ssi_issuer_input(&doc)?;
    let status = trust::Status::new(None);
    let issuer = authenticate_ssi_issuer_with_trust(
        &input,
        trust::NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        trust::configured,
        &SsiCertificateSignatures,
        &status,
    )?;
    let raw = bind_ssi_authenticated_mso(&issuer)?;
    let view = raw.view()?;
    let content = verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view)?;
    run(&content)?;
    assert_eq!(status.calls.get(), 1);
    Ok(())
}
fn rejected<T>(result: Result<T, mdoc_verifier::VerificationError>, reason: Reason) {
    assert_eq!(
        result.err().map(|e| e.reason()),
        Some(VerificationErrorReason::DeviceSignature(reason))
    );
}
fn crypto(reason: Sign1ErrorReason) -> Reason {
    Reason::Crypto(CryptoErrorReason::Sign1(reason).into())
}
#[test]
fn actual_authenticated_key_content_and_exact_payload_produce_borrowed_evidence()
-> Result<(), TestError> {
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        for (grant, element) in [
            (Grant::Absent, None),
            (Grant::Namespace, Some("device_value")),
            (Grant::Element, Some("device_value")),
        ] {
            let bytes = signed::signed(profile, grant, element, false, 1)?;
            with_content(bytes.as_bytes(), profile, |content| {
                let doc = content
                    .authenticated_mso()
                    .owner()
                    .issuer()
                    .input()
                    .document();
                let transcript = UnverifiedProximityTranscript::parse::<4096>(
                    signed::RAW,
                    ProximityHandoverMethod::Qr,
                    profile,
                )?;
                let payload = encode_proximity_device_authentication::<65536>(doc, &transcript)?;
                let proof = verify_ssi_device_signature(
                    &ReallyMeCrypto,
                    content,
                    &payload,
                    SUITES,
                    Sign1Limits::default(),
                )?;
                assert!(core::ptr::eq(proof.content(), content));
                assert!(core::ptr::eq(proof.payload(), &payload));
                assert!(core::ptr::eq(proof.payload().transcript(), &transcript));
                assert_eq!(proof.signature().suite(), Sign1Suite::Es256P256);
                assert_eq!(
                    proof.signature().original_key_cbor(),
                    content
                        .authenticated_mso()
                        .mso()
                        .device_key_info()
                        .unverified_device_key_cbor()
                );
                assert_eq!(
                    proof.signature().encoded_message(),
                    doc.device_signed().authentication().unverified_cose_array()
                );
                assert_eq!(proof.signature().detached_payload(), payload.as_encoded());
                assert_eq!(format!("{proof:?}"), "SsiDeviceSignature(REDACTED)");
                Ok(())
            })?;
        }
    }
    Ok(())
}
#[test]
fn wrong_key_and_each_changed_signature_byte_fail_authentication() -> Result<(), TestError> {
    let profile = IsoEncodingProfile::Iso2021;
    let wrong = signed::signed(profile, Grant::Absent, None, false, 2)?;
    let valid = signed::signed(profile, Grant::Absent, None, false, 1)?;
    let mut cases = vec![wrong];
    let root = UnverifiedDeviceResponse::parse::<65536>(valid.as_bytes(), profile)?;
    let doc = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let auth = doc.device_signed().authentication().unverified_cose_array();
    let start = auth.len().checked_sub(64).ok_or(TestError::Fixture)?;
    for index in start..auth.len() {
        let mut altered = zeroize::Zeroizing::new(auth.to_vec());
        *altered.get_mut(index).ok_or(TestError::Fixture)? ^= 1;
        cases.push(signed::replace(
            valid.as_bytes(),
            doc.device_signed().namespaces().as_encoded(),
            &altered,
            "deviceSignature",
        )?);
    }
    for bytes in cases {
        with_content(bytes.as_bytes(), profile, |content| {
            let doc = content
                .authenticated_mso()
                .owner()
                .issuer()
                .input()
                .document();
            let transcript = UnverifiedProximityTranscript::parse::<4096>(
                signed::RAW,
                ProximityHandoverMethod::Qr,
                profile,
            )?;
            let payload = encode_proximity_device_authentication::<65536>(doc, &transcript)?;
            rejected(
                verify_ssi_device_signature(
                    &ReallyMeCrypto,
                    content,
                    &payload,
                    SUITES,
                    Sign1Limits::default(),
                ),
                crypto(Sign1ErrorReason::AuthenticationFailed),
            );
            Ok(())
        })?;
    }
    Ok(())
}
#[test]
fn another_document_object_is_rejected_even_when_bytes_are_identical() -> Result<(), TestError> {
    let profile = IsoEncodingProfile::Iso2021;
    let bytes = signed::signed(profile, Grant::Absent, None, false, 1)?;
    with_content(bytes.as_bytes(), profile, |content| {
        let doc = content
            .authenticated_mso()
            .owner()
            .issuer()
            .input()
            .document();
        let duplicate = doc.response().document_at(0)?.ok_or(TestError::Fixture)?;
        assert_eq!(duplicate.as_encoded(), doc.as_encoded());
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            signed::RAW,
            ProximityHandoverMethod::Qr,
            profile,
        )?;
        let wrong = encode_proximity_device_authentication::<65536>(&duplicate, &transcript)?;
        rejected(
            verify_ssi_device_signature(
                &ReallyMeCrypto,
                content,
                &wrong,
                SUITES,
                Sign1Limits::default(),
            ),
            Reason::ContextMismatch,
        );
        Ok(())
    })
}
#[test]
fn changed_transcript_and_namespace_wrapper_are_not_normalized_for_verification()
-> Result<(), TestError> {
    let profile = IsoEncodingProfile::Iso2021;
    let wide = signed::signed(profile, Grant::Namespace, Some("device_value"), true, 1)?;
    with_content(wide.as_bytes(), profile, |content| {
        let doc = content
            .authenticated_mso()
            .owner()
            .issuer()
            .input()
            .document();
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            signed::RAW,
            ProximityHandoverMethod::Qr,
            profile,
        )?;
        let payload = encode_proximity_device_authentication::<65536>(doc, &transcript)?;
        verify_ssi_device_signature(
            &ReallyMeCrypto,
            content,
            &payload,
            SUITES,
            Sign1Limits::default(),
        )?;
        let other = UnverifiedProximityTranscript::parse::<4096>(
            include_bytes!("../../../fuzz/seeds/session_setup/raw-qr"),
            ProximityHandoverMethod::Qr,
            profile,
        )?;
        let wrong = encode_proximity_device_authentication::<65536>(doc, &other)?;
        rejected(
            verify_ssi_device_signature(
                &ReallyMeCrypto,
                content,
                &wrong,
                SUITES,
                Sign1Limits::default(),
            ),
            crypto(Sign1ErrorReason::AuthenticationFailed),
        );
        Ok(())
    })?;
    let root = UnverifiedDeviceResponse::parse::<65536>(wide.as_bytes(), profile)?;
    let doc = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let mut ns = zeroize::Zeroizing::new(vec![0xd8, 24]);
    ns.extend_from_slice(
        doc.device_signed()
            .namespaces()
            .as_encoded()
            .get(3..)
            .ok_or(TestError::Fixture)?,
    );
    let normalized = signed::replace(
        wide.as_bytes(),
        &ns,
        doc.device_signed().authentication().unverified_cose_array(),
        "deviceSignature",
    )?;
    with_content(normalized.as_bytes(), profile, |content| {
        let doc = content
            .authenticated_mso()
            .owner()
            .issuer()
            .input()
            .document();
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            signed::RAW,
            ProximityHandoverMethod::Qr,
            profile,
        )?;
        let payload = encode_proximity_device_authentication::<65536>(doc, &transcript)?;
        rejected(
            verify_ssi_device_signature(
                &ReallyMeCrypto,
                content,
                &payload,
                SUITES,
                Sign1Limits::default(),
            ),
            crypto(Sign1ErrorReason::AuthenticationFailed),
        );
        Ok(())
    })
}
#[test]
fn missing_grants_empty_allowlists_and_mac_choice_never_become_signature_proof()
-> Result<(), TestError> {
    let profile = IsoEncodingProfile::Iso2021;
    for (grant, element, expected) in [
        (
            Grant::Absent,
            "device_value",
            mdoc_core::KeyAuthorizationErrorReason::MissingAuthorizations,
        ),
        (
            Grant::Element,
            "other",
            mdoc_core::KeyAuthorizationErrorReason::ElementNotAuthorized,
        ),
    ] {
        let bytes = signed::signed(profile, grant, Some(element), false, 1)?;
        let error = with_content(bytes.as_bytes(), profile, |_| Err(TestError::Fixture));
        match error {
            Err(TestError::Verification(error)) => assert_eq!(
                error.reason(),
                VerificationErrorReason::Reader(
                    mdoc_core::ErrorReason::KeyAuthorization(expected).into()
                )
            ),
            other => return other.and(Err(TestError::Fixture)),
        }
    }
    let valid = signed::signed(profile, Grant::Absent, None, false, 1)?;
    with_content(valid.as_bytes(), profile, |content| {
        let doc = content
            .authenticated_mso()
            .owner()
            .issuer()
            .input()
            .document();
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            signed::RAW,
            ProximityHandoverMethod::Qr,
            profile,
        )?;
        let payload = encode_proximity_device_authentication::<65536>(doc, &transcript)?;
        rejected(
            verify_ssi_device_signature(
                &ReallyMeCrypto,
                content,
                &payload,
                &[],
                Sign1Limits::default(),
            ),
            crypto(Sign1ErrorReason::SuiteNotAllowed),
        );
        Ok(())
    })?;
    let root = UnverifiedDeviceResponse::parse::<65536>(valid.as_bytes(), profile)?;
    let doc = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let mac = signed::replace(
        valid.as_bytes(),
        doc.device_signed().namespaces().as_encoded(),
        doc.device_signed().authentication().unverified_cose_array(),
        "deviceMac",
    )?;
    with_content(mac.as_bytes(), profile, |content| {
        let doc = content
            .authenticated_mso()
            .owner()
            .issuer()
            .input()
            .document();
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            signed::RAW,
            ProximityHandoverMethod::Qr,
            profile,
        )?;
        let payload = encode_proximity_device_authentication::<65536>(doc, &transcript)?;
        rejected(
            verify_ssi_device_signature(
                &ReallyMeCrypto,
                content,
                &payload,
                SUITES,
                Sign1Limits::default(),
            ),
            Reason::WrongMechanism,
        );
        Ok(())
    })
}

#[derive(Clone, Copy)]
enum Substitution {
    Encoded,
    Key,
    Payload,
    Profile,
    Purpose,
}
struct Substitute<'a> {
    change: Substitution,
    dropped: &'a std::cell::Cell<bool>,
}
struct Evidence<'a> {
    input: mdoc_crypto::Sign1Request<'a>,
    change: Substitution,
    dropped: &'a std::cell::Cell<bool>,
}
impl Drop for Evidence<'_> {
    fn drop(&mut self) {
        self.dropped.set(true);
    }
}
impl zeroize::ZeroizeOnDrop for Evidence<'_> {}
impl Sign1Evidence for Evidence<'_> {
    fn suite(&self) -> Sign1Suite {
        Sign1Suite::Es256P256
    }
    fn encoded_message(&self) -> &[u8] {
        if matches!(self.change, Substitution::Encoded) {
            &[]
        } else {
            self.input.encoded
        }
    }
    fn original_key_cbor(&self) -> &[u8] {
        if matches!(self.change, Substitution::Key) {
            &[]
        } else {
            self.input.key_cbor
        }
    }
    fn detached_payload(&self) -> &[u8] {
        if matches!(self.change, Substitution::Payload) {
            &[]
        } else {
            self.input.detached_payload
        }
    }
    fn protected_header_bytes(&self) -> &[u8] {
        b"\xa1\x01\x26"
    }
    fn profile(&self) -> IsoEncodingProfile {
        if matches!(self.change, Substitution::Profile) {
            IsoEncodingProfile::Edition2Draft
        } else {
            self.input.profile
        }
    }
    fn purpose(&self) -> mdoc_crypto::DetachedSign1Purpose {
        if matches!(self.change, Substitution::Purpose) {
            mdoc_crypto::DetachedSign1Purpose::ReaderAuthentication
        } else {
            self.input.purpose
        }
    }
}
impl mdoc_crypto::DetachedSign1Provider for Substitute<'_> {
    type Receipt<'a>
        = Evidence<'a>
    where
        Self: 'a;
    fn verify_detached_sign1<'a>(
        &'a self,
        input: mdoc_crypto::Sign1Request<'a>,
    ) -> Result<Self::Receipt<'a>, mdoc_crypto::CryptoError> {
        Ok(Evidence {
            input,
            change: self.change,
            dropped: self.dropped,
        })
    }
}
#[test]
fn every_provider_context_substitution_drops_evidence_and_returns_fixed_reason()
-> Result<(), TestError> {
    let profile = IsoEncodingProfile::Iso2021;
    let bytes = signed::signed(profile, Grant::Absent, None, false, 1)?;
    with_content(bytes.as_bytes(), profile, |content| {
        let doc = content
            .authenticated_mso()
            .owner()
            .issuer()
            .input()
            .document();
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            signed::RAW,
            ProximityHandoverMethod::Qr,
            profile,
        )?;
        let payload = encode_proximity_device_authentication::<65536>(doc, &transcript)?;
        for change in [
            Substitution::Encoded,
            Substitution::Key,
            Substitution::Payload,
            Substitution::Profile,
            Substitution::Purpose,
        ] {
            let dropped = std::cell::Cell::new(false);
            let provider = Substitute {
                change,
                dropped: &dropped,
            };
            rejected(
                verify_ssi_device_signature(
                    &provider,
                    content,
                    &payload,
                    SUITES,
                    Sign1Limits::default(),
                ),
                Reason::ProviderContract,
            );
            assert!(dropped.get());
        }
        Ok(())
    })
}

#[test]
fn es384_proof_uses_the_p384_key_from_the_authenticated_mso() -> Result<(), TestError> {
    const ES384: &[Sign1Suite] = &[Sign1Suite::Es384P384];
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let bytes = signed::signed_es384(profile)?;
        with_content(bytes.as_bytes(), profile, |content| {
            let document = content
                .authenticated_mso()
                .owner()
                .issuer()
                .input()
                .document();
            let transcript = UnverifiedProximityTranscript::parse::<4096>(
                signed::RAW,
                ProximityHandoverMethod::Qr,
                profile,
            )?;
            let payload = encode_proximity_device_authentication::<65536>(document, &transcript)?;
            let proof = verify_ssi_device_signature(
                &ReallyMeCrypto,
                content,
                &payload,
                ES384,
                Sign1Limits::default(),
            )?;
            assert_eq!(proof.signature().suite(), Sign1Suite::Es384P384);
            assert_eq!(
                proof.signature().original_key_cbor(),
                signed::signatures::KEY_ES384
            );
            assert_eq!(proof.signature().detached_payload(), payload.as_encoded());
            rejected(
                verify_ssi_device_signature(
                    &ReallyMeCrypto,
                    content,
                    &payload,
                    SUITES,
                    Sign1Limits::default(),
                ),
                crypto(Sign1ErrorReason::SuiteNotAllowed),
            );
            Ok(())
        })?;
    }
    Ok(())
}
