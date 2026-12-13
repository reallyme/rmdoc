// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact detached ISO signatures, strict suite/key policy and bounded ownership.
#[path = "support/create_sign1.rs"]
mod fixture;
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DetachedSign1Provider, DetachedSign1Purpose, MAX_SIGN1_BYTES,
    MAX_SIGN1_KEY_BYTES, MAX_SIGN1_PAYLOAD_BYTES, ReallyMeCrypto, Sign1ErrorReason as Reason,
    Sign1Evidence, Sign1Limits, Sign1Request, Sign1Suite, VerifiedSign1,
};
use zeroize::Zeroizing;
const PAYLOAD: &[u8] = b"synthetic exact authentication payload";
const SUITES: &[Sign1Suite] = &[Sign1Suite::Es256P256];
#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("synthetic signing failed")]
    Cose(#[from] cose::CoseError),
    #[error("reader signature failed")]
    Crypto(#[from] CryptoError),
    #[error("synthetic byte missing")]
    Missing,
}
static_assertions::assert_impl_all!(VerifiedSign1<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(VerifiedSign1<'static>:Clone,Copy,core::fmt::Display);
fn request<'a>(encoded: &'a [u8], key: &'a [u8], payload: &'a [u8]) -> Sign1Request<'a> {
    Sign1Request {
        encoded,
        key_cbor: key,
        detached_payload: payload,
        profile: IsoEncodingProfile::Iso2021,
        purpose: DetachedSign1Purpose::DeviceAuthentication,
        allowed_suites: SUITES,
        limits: Sign1Limits::default(),
    }
}
fn rejected<T>(result: Result<T, CryptoError>, reason: Reason) {
    assert_eq!(
        result.err().map(CryptoError::reason),
        Some(CryptoErrorReason::Sign1(reason))
    );
}
#[test]
fn original_inputs_and_protected_headers_remain_bound_under_both_profiles() -> Result<(), TestError>
{
    let encoded = fixture::sign(PAYLOAD, 1, &[], false)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let mut input = request(&encoded, fixture::KEY, PAYLOAD);
        input.profile = profile;
        let proof = ReallyMeCrypto.verify_detached_sign1(input)?;
        assert_eq!(proof.suite(), Sign1Suite::Es256P256);
        assert_eq!(proof.profile(), profile);
        assert_eq!(proof.purpose(), DetachedSign1Purpose::DeviceAuthentication);
        assert_eq!(proof.encoded_message(), encoded.as_slice());
        assert_eq!(proof.encoded_message().as_ptr(), encoded.as_ptr());
        assert_eq!(proof.original_key_cbor().as_ptr(), fixture::KEY.as_ptr());
        assert_eq!(proof.detached_payload().as_ptr(), PAYLOAD.as_ptr());
        assert_eq!(proof.protected_header_bytes(), b"\xa1\x01\x26");
        assert_eq!(format!("{proof:?}"), "VerifiedSign1(REDACTED)");
    }
    Ok(())
}
#[test]
fn changed_payload_key_signature_or_aad_never_verifies() -> Result<(), TestError> {
    let encoded = fixture::sign(PAYLOAD, 1, &[], false)?;
    rejected(
        ReallyMeCrypto.verify_detached_sign1(request(&encoded, fixture::KEY, b"changed")),
        Reason::AuthenticationFailed,
    );
    for encoded in [
        fixture::sign(PAYLOAD, 2, &[], false)?,
        fixture::sign(PAYLOAD, 1, b"nonempty", false)?,
    ] {
        rejected(
            ReallyMeCrypto.verify_detached_sign1(request(&encoded, fixture::KEY, PAYLOAD)),
            Reason::AuthenticationFailed,
        );
    }
    // COSE ES256 signatures have a 64-byte fixed-width r||s suffix.
    let start = encoded.len().checked_sub(64).ok_or(TestError::Missing)?;
    for index in start..encoded.len() {
        let mut changed = Zeroizing::new(encoded.to_vec());
        *changed.get_mut(index).ok_or(TestError::Missing)? ^= 1;
        rejected(
            ReallyMeCrypto.verify_detached_sign1(request(&changed, fixture::KEY, PAYLOAD)),
            Reason::AuthenticationFailed,
        );
    }
    Ok(())
}
#[test]
fn allowlist_is_explicit_and_envelopes_are_untagged_and_detached() -> Result<(), TestError> {
    let encoded = fixture::sign(PAYLOAD, 1, &[], false)?;
    let mut input = request(&encoded, fixture::KEY, PAYLOAD);
    input.allowed_suites = &[];
    rejected(
        ReallyMeCrypto.verify_detached_sign1(input),
        Reason::SuiteNotAllowed,
    );
    let attached = fixture::sign(PAYLOAD, 1, &[], true)?;
    let mut tagged = Zeroizing::new(vec![0xd2]);
    tagged.extend_from_slice(&encoded);
    for wrong in [attached.as_slice(), tagged.as_slice(), &encoded[..10]] {
        rejected(
            ReallyMeCrypto.verify_detached_sign1(request(wrong, fixture::KEY, PAYLOAD)),
            Reason::ContainerRejected,
        );
    }
    for registration in [0x27, 0x28] {
        let mut algorithm = Zeroizing::new(encoded.to_vec());
        // EdDSA (-8) and ESP256 (-9) are distinct from the ISO ES256 (-7).
        *algorithm.get_mut(4).ok_or(TestError::Missing)? = registration;
        rejected(
            ReallyMeCrypto.verify_detached_sign1(request(&algorithm, fixture::KEY, PAYLOAD)),
            Reason::ContainerRejected,
        );
    }

    Ok(())
}
#[test]
fn key_public_material_curve_algorithm_and_usage_are_checked() -> Result<(), TestError> {
    let encoded = fixture::sign(PAYLOAD, 1, &[], false)?;
    let mut private = Zeroizing::new(fixture::KEY.to_vec());
    *private.first_mut().ok_or(TestError::Missing)? = 0xa5;
    private.extend_from_slice(b"\x23\x58\x20");
    private.extend_from_slice(&[1; 32]);
    let mut wrong_curve = Zeroizing::new(fixture::KEY.to_vec());
    *wrong_curve.get_mut(4).ok_or(TestError::Missing)? = 2;
    let mut invalid_point = Zeroizing::new(fixture::KEY.to_vec());
    *invalid_point.last_mut().ok_or(TestError::Missing)? ^= 1;
    let mut wrong_alg = Zeroizing::new(fixture::KEY.to_vec());
    *wrong_alg.first_mut().ok_or(TestError::Missing)? = 0xa5;
    wrong_alg.extend_from_slice(b"\x03\x27");
    let mut wrong_usage = Zeroizing::new(fixture::KEY.to_vec());
    *wrong_usage.first_mut().ok_or(TestError::Missing)? = 0xa5;
    wrong_usage.extend_from_slice(b"\x04\x81\x01");
    for key in [
        &[][..],
        private.as_slice(),
        wrong_curve.as_slice(),
        invalid_point.as_slice(),
        wrong_alg.as_slice(),
        wrong_usage.as_slice(),
    ] {
        rejected(
            ReallyMeCrypto.verify_detached_sign1(request(&encoded, key, PAYLOAD)),
            Reason::KeyRejected,
        );
    }
    let mut metadata = Zeroizing::new(fixture::KEY.to_vec());
    *metadata.first_mut().ok_or(TestError::Missing)? = 0xa7;
    metadata.extend_from_slice(b"\x02\x42id\x03\x26\x04\x81\x02");
    // The generator's Y coordinate is odd. Retain the original permitted COSE
    // compression while the shared provider owns point decompression/validation.
    let prefix = fixture::KEY.get(..41).ok_or(TestError::Missing)?;
    let mut compressed = Zeroizing::new(prefix.to_vec());
    compressed.push(0xf5);
    for key in [metadata.as_slice(), compressed.as_slice()] {
        let proof = ReallyMeCrypto.verify_detached_sign1(request(&encoded, key, PAYLOAD))?;
        assert_eq!(proof.original_key_cbor(), key);
        assert_eq!(proof.original_key_cbor().as_ptr(), key.as_ptr());
    }
    Ok(())
}
#[test]
fn per_call_limits_are_exact_and_cannot_raise_the_reviewed_ceiling() -> Result<(), TestError> {
    let encoded = fixture::sign(PAYLOAD, 1, &[], false)?;
    for (e, p, k) in [
        (
            MAX_SIGN1_BYTES.checked_add(1).ok_or(TestError::Missing)?,
            0,
            0,
        ),
        (
            0,
            MAX_SIGN1_PAYLOAD_BYTES
                .checked_add(1)
                .ok_or(TestError::Missing)?,
            0,
        ),
        (
            0,
            0,
            MAX_SIGN1_KEY_BYTES
                .checked_add(1)
                .ok_or(TestError::Missing)?,
        ),
    ] {
        rejected(Sign1Limits::new(e, p, k), Reason::InvalidLimits);
    }
    let sizes = (encoded.len(), PAYLOAD.len(), fixture::KEY.len());
    let mut input = request(&encoded, fixture::KEY, PAYLOAD);
    input.limits = Sign1Limits::new(sizes.0, sizes.1, sizes.2)?;
    ReallyMeCrypto.verify_detached_sign1(input)?;
    for (e, p, k) in [
        (0, sizes.1, sizes.2),
        (sizes.0, 0, sizes.2),
        (sizes.0, sizes.1, 0),
    ] {
        let mut input = request(&encoded, fixture::KEY, PAYLOAD);
        input.limits = Sign1Limits::new(e, p, k)?;
        rejected(
            ReallyMeCrypto.verify_detached_sign1(input),
            Reason::InputLimit,
        );
    }
    Ok(())
}
#[test]
fn whole_request_authentication_requires_the_draft_profile() -> Result<(), TestError> {
    let encoded = fixture::sign(PAYLOAD, 1, &[], false)?;
    let mut input = request(&encoded, fixture::KEY, PAYLOAD);
    input.purpose = DetachedSign1Purpose::ReaderAuthenticationAll;
    rejected(
        ReallyMeCrypto.verify_detached_sign1(input),
        Reason::ContainerRejected,
    );
    let mut input = request(&encoded, fixture::KEY, PAYLOAD);
    input.purpose = DetachedSign1Purpose::ReaderAuthenticationAll;
    input.profile = IsoEncodingProfile::Edition2Draft;
    ReallyMeCrypto.verify_detached_sign1(input)?;
    Ok(())
}

#[test]
fn independent_fixed_sig_structure_known_answer_remains_valid() -> Result<(), CryptoError> {
    // Independently evaluated RFC 9052 section 4.4 Signature1 with exact protected
    // ES256, empty AAD and the synthetic scalar-one public key.
    const KNOWN: &[u8] = &hex_literal::hex!(
        "8443a10126a0f658402574be1d0d94892ff48221505c754f5e7c0dcce509cfd25d6870ea9ed86a5854c0e96555322e476c1a6142e5834ff55b6ff8383c6f1d693678856d4fbb8f7e95"
    );
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let mut input = request(KNOWN, fixture::KEY, PAYLOAD);
        input.profile = profile;
        let proof = ReallyMeCrypto.verify_detached_sign1(input)?;
        assert_eq!(proof.detached_payload(), PAYLOAD);
    }
    Ok(())
}

#[test]
fn optional_base_iv_is_retained_without_affecting_signature_verification() -> Result<(), TestError>
{
    let encoded = fixture::sign(PAYLOAD, 1, &[], false)?;
    let mut prefix = Zeroizing::new(fixture::KEY.to_vec());
    *prefix.first_mut().ok_or(TestError::Missing)? = 0xa5;
    prefix.push(5);
    // RFC 8152 section 7.1 defines Base IV as a byte string. Signature
    // verification must preserve the key encoding without using an IV.
    for value in [b"\x40".as_slice(), b"\x41\x00", b"\x43\x00\x01\x02"] {
        let mut key = Zeroizing::new(prefix.to_vec());
        key.extend_from_slice(value);
        let proof = ReallyMeCrypto.verify_detached_sign1(request(&encoded, &key, PAYLOAD))?;
        assert_eq!(proof.original_key_cbor(), key.as_slice());
        assert_eq!(proof.original_key_cbor().as_ptr(), key.as_ptr());
    }
    let mut malformed = prefix;
    malformed.push(0);
    rejected(
        ReallyMeCrypto.verify_detached_sign1(request(&encoded, &malformed, PAYLOAD)),
        Reason::KeyRejected,
    );
    Ok(())
}

#[test]
fn es384_device_signature_binds_exact_suite_key_and_payload() -> Result<(), TestError> {
    const BOTH: &[Sign1Suite] = &[Sign1Suite::Es256P256, Sign1Suite::Es384P384];
    const ES384: &[Sign1Suite] = &[Sign1Suite::Es384P384];
    let encoded = fixture::sign_es384(PAYLOAD)?;
    let es256 = fixture::sign(PAYLOAD, 1, &[], false)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let input = |encoded, key, payload, allowed_suites| Sign1Request {
            profile,
            allowed_suites,
            ..request(encoded, key, payload)
        };
        for allowed in [BOTH, ES384] {
            let proof = ReallyMeCrypto.verify_detached_sign1(input(
                &encoded,
                fixture::KEY_ES384,
                PAYLOAD,
                allowed,
            ))?;
            assert_eq!(proof.suite(), Sign1Suite::Es384P384);
            assert_eq!(proof.protected_header_bytes(), b"\xa1\x01\x38\x22");
            assert_eq!(
                proof.original_key_cbor().as_ptr(),
                fixture::KEY_ES384.as_ptr()
            );
            assert_eq!(proof.detached_payload(), PAYLOAD);
        }
        rejected(
            ReallyMeCrypto.verify_detached_sign1(input(
                &encoded,
                fixture::KEY_ES384,
                PAYLOAD,
                SUITES,
            )),
            Reason::SuiteNotAllowed,
        );
        for (signature, key) in [
            (encoded.as_slice(), fixture::KEY),
            (es256.as_slice(), fixture::KEY_ES384),
        ] {
            rejected(
                ReallyMeCrypto.verify_detached_sign1(input(signature, key, PAYLOAD, BOTH)),
                Reason::ContainerRejected,
            );
        }
        rejected(
            ReallyMeCrypto.verify_detached_sign1(input(
                &encoded,
                fixture::KEY_ES384,
                b"changed",
                BOTH,
            )),
            Reason::AuthenticationFailed,
        );
    }
    Ok(())
}

#[test]
fn es512_device_signature_accepts_the_exact_p521_known_answer() -> Result<(), TestError> {
    const KEY: &[u8] = &hex_literal::hex!(
        "a40102200321584201afc3698d5631fd65351d1eecfb99ba089e86cd5899ed74fe3089e0781ea8
         faa78905a4ad0f08a20eeb1d2c814465de19303b7eb8e98796fa596a1d6fd1ca59320222584200
         64b0e4ef648bbb9dde7841bc43bc6544bb6130ac8b55bddefae81fc592d9815515f3f12e2eab30
         6c7301198bdbe6d880cafafcc613cc73297e22a405830209f7d3"
    );
    // The synthetic signature covers the independent RFC 9052 Sig_structure.
    const SIGNATURE: &[u8] = &hex_literal::hex!(
        "8444a1013823a0f6588401e19c395818103bc5078c501211c6919d59225776515bec35f3f92cca
         f492f60bbb61d33dac1b0dbd807e1ce4ad02726b927f1db24e63f519eaf71a5ed15711e8830125
         2851c8ffa25a47bda07a78794dedfecd82a24b591495910b5c3e820b6030e93c8833dbe370d888
         e98c3bf783de9625bacbb6fba0f3c74281f3a0223d03138fe0"
    );
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let input = |payload| Sign1Request {
            profile,
            allowed_suites: &[
                Sign1Suite::Es256P256,
                Sign1Suite::Es384P384,
                Sign1Suite::Es512P521,
            ],
            ..request(SIGNATURE, KEY, payload)
        };
        let evidence = ReallyMeCrypto.verify_detached_sign1(input(PAYLOAD))?;
        assert_eq!(evidence.suite(), Sign1Suite::Es512P521);
        assert_eq!(evidence.protected_header_bytes(), b"\xa1\x01\x38\x23");
        rejected(
            ReallyMeCrypto.verify_detached_sign1(input(b"changed")),
            Reason::AuthenticationFailed,
        );
        rejected(
            ReallyMeCrypto.verify_detached_sign1(request(SIGNATURE, KEY, PAYLOAD)),
            Reason::SuiteNotAllowed,
        );
    }
    Ok(())
}

#[test]
fn eddsa_device_signature_accepts_the_exact_ed25519_known_answer() -> Result<(), TestError> {
    const KEY: &[u8] = &hex_literal::hex!(
        "a301012006215820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
    );
    // The synthetic OKP signature covers an independently encoded Sig_structure.
    const SIGNATURE: &[u8] = &hex_literal::hex!(
        "8443a10127a0f65840f5e9b932283e3b487be9c90bac52ea4d9ee34bf05ae7168ddaf5ef0f
         6f3709553e1fabc493b6ff45640be8da6d18f050f7200548be3abb3cf515f808ab0ce10a"
    );
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let input = |payload| Sign1Request {
            profile,
            allowed_suites: &[Sign1Suite::EdDsaEd25519],
            ..request(SIGNATURE, KEY, payload)
        };
        let evidence = ReallyMeCrypto.verify_detached_sign1(input(PAYLOAD))?;
        assert_eq!(evidence.suite(), Sign1Suite::EdDsaEd25519);
        assert_eq!(evidence.protected_header_bytes(), b"\xa1\x01\x27");
        rejected(
            ReallyMeCrypto.verify_detached_sign1(input(b"changed")),
            Reason::AuthenticationFailed,
        );
        rejected(
            ReallyMeCrypto.verify_detached_sign1(request(SIGNATURE, KEY, PAYLOAD)),
            Reason::SuiteNotAllowed,
        );
    }
    Ok(())
}
