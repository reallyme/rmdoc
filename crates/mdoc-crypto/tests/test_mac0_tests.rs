// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Detached Mac0 known answers, input binding, strict policy and failure boundaries.

use hex_literal::hex;
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DetachedMac0Provider, MAX_MAC0_AAD_BYTES, MAX_MAC0_BYTES,
    MAX_MAC0_PAYLOAD_BYTES, Mac0ErrorReason, Mac0Evidence, Mac0Limits, Mac0Request, Mac256Key,
    MacAlgorithm, ReallyMeCrypto, SecretBytes, VerifiedMac0,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use secrecy::ExposeSecret;
use static_assertions::{assert_impl_all, assert_not_impl_any};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const KEY: [u8; 32] = [0x42; 32];
const PAYLOAD: &[u8] = b"synthetic detached payload";
// RFC 9052 section 6.3 MAC_structure, independently evaluated with Python's
// standard-library HMAC-SHA256. No round-trip generator supplies expected tags.
const ENCODED: [u8; 41] = hex!(
    "8443a10105a0f65820
    c655d876ba915f413d2ef6ec215f6f6b9dd725a7712df44ba7acd9db17d1fc96"
);

assert_impl_all!(Mac256Key: ZeroizeOnDrop, Send, Sync);
assert_impl_all!(VerifiedMac0<'static>: ZeroizeOnDrop, Send, Sync);
assert_not_impl_any!(Mac256Key: Clone, Copy, core::fmt::Debug, core::fmt::Display, ExposeSecret<[u8]>);
assert_not_impl_any!(VerifiedMac0<'static>: Clone, Copy, core::fmt::Debug, core::fmt::Display);

fn request<'a>(encoded: &'a [u8], payload: &'a [u8], aad: &'a [u8]) -> Mac0Request<'a> {
    Mac0Request {
        profile: mdoc_core::IsoEncodingProfile::Edition2Draft,
        encoded,
        detached_payload: payload,
        external_aad: aad,
        allowed_algorithms: &[MacAlgorithm::Hmac256_256],
        limits: Mac0Limits::default(),
    }
}

fn verify<'a>(
    encoded: &'a [u8],
    payload: &'a [u8],
    aad: &'a [u8],
) -> Result<VerifiedMac0<'a>, CryptoError> {
    // Key ownership deliberately ends before the returned evidence lifetime.
    let key = Mac256Key::from_slice(&KEY)?;
    ReallyMeCrypto.verify_detached_mac0(&key, request(encoded, payload, aad))
}

fn rejected<T>(result: Result<T, CryptoError>, reason: Mac0ErrorReason) {
    assert_eq!(
        result.err().map(CryptoError::reason),
        Some(CryptoErrorReason::Mac0(reason))
    );
}

fn bstr(bytes: &[u8], output: &mut Vec<u8>) -> Result<(), CryptoError> {
    let len = u8::try_from(bytes.len()).map_err(|_| CryptoErrorReason::InputTooLarge)?;
    if len < 24 {
        output.push(
            0x40_u8
                .checked_add(len)
                .ok_or(CryptoErrorReason::LengthOverflow)?,
        );
    } else {
        output.extend_from_slice(&[0x58, len]);
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn frame(
    protected: &[u8],
    unprotected: &[u8],
    payload_slot: u8,
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut output = Zeroizing::new(vec![0x84]);
    bstr(protected, &mut output)?;
    output.extend_from_slice(unprotected);
    output.push(payload_slot);
    bstr(tag, &mut output)?;
    Ok(output)
}

#[test]
fn independent_known_answer_verifies_both_outer_tag_profiles() -> Result<(), CryptoError> {
    let mut tagged = Zeroizing::new(vec![0xd1]);
    tagged.extend_from_slice(&ENCODED);
    for encoded in [ENCODED.as_slice(), tagged.as_slice()] {
        let receipt = verify(encoded, PAYLOAD, &[])?;
        assert_eq!(receipt.algorithm().cose_id(), 5);
        assert_eq!(receipt.protected_header_bytes(), hex!("a10105"));
        assert_eq!(receipt.protected_key_id(), None);
        assert_eq!(receipt.encoded_message(), encoded);
        assert_eq!(receipt.encoded_message().as_ptr(), encoded.as_ptr());
        assert_eq!(receipt.detached_payload(), PAYLOAD);
        assert_eq!(receipt.detached_payload().as_ptr(), PAYLOAD.as_ptr());
        assert!(receipt.external_aad().is_empty());
    }
    Ok(())
}

#[test]
fn derived_material_can_enter_the_non_exporting_mac_role() -> Result<(), CryptoError> {
    let material = SecretBytes::<32>::from_slice(&KEY)?;
    let key = Mac256Key::from_derived(material)?;
    let receipt = ReallyMeCrypto.verify_detached_mac0(&key, request(&ENCODED, PAYLOAD, &[]))?;
    assert_eq!(receipt.algorithm(), MacAlgorithm::Hmac256_256);
    for invalid in [&[][..], &[0; 31][..], &[0; 33][..]] {
        assert_eq!(
            Mac256Key::from_slice(invalid)
                .err()
                .map(CryptoError::reason),
            Some(CryptoErrorReason::InvalidSecretLength)
        );
    }
    Ok(())
}

#[test]
fn each_authenticated_input_and_every_tag_byte_are_bound() -> Result<(), CryptoError> {
    rejected(
        verify(&ENCODED, b"changed", &[]),
        Mac0ErrorReason::AuthenticationFailed,
    );
    rejected(
        verify(&ENCODED, PAYLOAD, b"changed"),
        Mac0ErrorReason::AuthenticationFailed,
    );
    let wrong = Mac256Key::from_slice(&[0x24; 32])?;
    rejected(
        ReallyMeCrypto.verify_detached_mac0(&wrong, request(&ENCODED, PAYLOAD, &[])),
        Mac0ErrorReason::AuthenticationFailed,
    );
    for index in 9..ENCODED.len() {
        let mut encoded = ENCODED;
        encoded[index] ^= 1;
        rejected(
            verify(&encoded, PAYLOAD, &[]),
            Mac0ErrorReason::AuthenticationFailed,
        );
    }
    Ok(())
}

#[test]
fn protected_header_order_and_key_identifier_are_authenticated() -> Result<(), CryptoError> {
    let tag = hex!("3c7657602eb79f027e46c99dd859b8577a6904f031797df8158c20de977b5faf");
    let encoded = frame(&hex!("a2044269640105"), &[0xa0], 0xf6, &tag)?;
    let receipt = verify(&encoded, PAYLOAD, b"reader aad")?;
    assert_eq!(receipt.protected_key_id(), Some(b"id".as_slice()));
    assert_eq!(receipt.protected_header_bytes(), hex!("a2044269640105"));
    assert_eq!(receipt.external_aad(), b"reader aad");
    let reordered = frame(&hex!("a2010504426964"), &[0xa0], 0xf6, &tag)?;
    rejected(
        verify(&reordered, PAYLOAD, b"reader aad"),
        Mac0ErrorReason::AuthenticationFailed,
    );
    Ok(())
}

#[test]
fn unprotected_identifiers_are_neither_trusted_nor_used_to_select_keys() -> Result<(), CryptoError>
{
    let encoded = frame(
        &hex!("a10105"),
        &hex!("a104426964"),
        0xf6,
        &hex!("c655d876ba915f413d2ef6ec215f6f6b9dd725a7712df44ba7acd9db17d1fc96"),
    )?;
    let receipt = verify(&encoded, PAYLOAD, &[])?;
    assert_eq!(receipt.protected_key_id(), None);
    Ok(())
}

#[test]
fn empty_allowlists_and_other_exact_registrations_fail_closed() -> Result<(), CryptoError> {
    let key = Mac256Key::from_slice(&KEY)?;
    let mut input = request(&ENCODED, PAYLOAD, &[]);
    input.allowed_algorithms = &[];
    rejected(
        ReallyMeCrypto.verify_detached_mac0(&key, input),
        Mac0ErrorReason::UnsupportedAlgorithm,
    );
    let other = frame(&hex!("a10104"), &[0xa0], 0xf6, &[0; 8])?;
    rejected(
        verify(&other, PAYLOAD, &[]),
        Mac0ErrorReason::UnsupportedAlgorithm,
    );
    Ok(())
}

#[test]
fn malformed_and_disallowed_headers_have_fixed_failure_reasons() -> Result<(), CryptoError> {
    let cases = [
        (
            hex!("a10105").to_vec(),
            hex!("a1028101").to_vec(),
            Mac0ErrorReason::UnprotectedSecurityHeader,
        ),
        (
            hex!("a201050105").to_vec(),
            vec![0xa0],
            Mac0ErrorReason::DuplicateHeader,
        ),
        (
            vec![0xa0],
            vec![0xa0],
            Mac0ErrorReason::MissingProtectedAlgorithm,
        ),
        (
            hex!("a301050281182a182a00").to_vec(),
            vec![0xa0],
            Mac0ErrorReason::UnsupportedCriticalHeader,
        ),
        (
            hex!("a10105").to_vec(),
            hex!("a10105").to_vec(),
            Mac0ErrorReason::DuplicateHeader,
        ),
    ];
    for (protected, unprotected, reason) in cases {
        let encoded = frame(&protected, &unprotected, 0xf6, &[0; 32])?;
        rejected(verify(&encoded, PAYLOAD, &[]), reason);
    }
    Ok(())
}

#[test]
fn malformed_transport_attached_payload_and_tag_lengths_are_rejected() -> Result<(), CryptoError> {
    let mut trailing = ENCODED.to_vec();
    trailing.push(0);
    rejected(
        verify(&trailing, PAYLOAD, &[]),
        Mac0ErrorReason::MalformedCbor,
    );
    rejected(
        verify(&ENCODED[..40], PAYLOAD, &[]),
        Mac0ErrorReason::MalformedCbor,
    );
    let mut nonpreferred = vec![0x98, 4];
    nonpreferred.extend_from_slice(&ENCODED[1..]);
    rejected(
        verify(&nonpreferred, PAYLOAD, &[]),
        Mac0ErrorReason::NonPreferredEncoding,
    );
    let mut wrong_tag = vec![0xd2];
    wrong_tag.extend_from_slice(&ENCODED);
    rejected(
        verify(&wrong_tag, PAYLOAD, &[]),
        Mac0ErrorReason::UnexpectedTag,
    );
    for size in [0, 8, 31, 33] {
        let encoded = frame(&hex!("a10105"), &[0xa0], 0xf6, &vec![0; size])?;
        rejected(
            verify(&encoded, PAYLOAD, &[]),
            Mac0ErrorReason::InvalidTagLength,
        );
    }
    let attached = frame(&hex!("a10105"), &[0xa0], 0x40, &[0; 32])?;
    rejected(
        verify(&attached, PAYLOAD, &[]),
        Mac0ErrorReason::DetachedPayloadRequired,
    );
    Ok(())
}

#[test]
fn limits_cannot_be_raised_and_each_call_can_lower_them() -> Result<(), CryptoError> {
    for limits in [
        (MAX_MAC0_BYTES.checked_add(1), Some(0), Some(0)),
        (Some(0), MAX_MAC0_PAYLOAD_BYTES.checked_add(1), Some(0)),
        (Some(0), Some(0), MAX_MAC0_AAD_BYTES.checked_add(1)),
    ] {
        let (Some(encoded), Some(payload), Some(aad)) = limits else {
            return Err(CryptoErrorReason::LengthOverflow.into());
        };
        rejected(
            Mac0Limits::new(encoded, payload, aad),
            Mac0ErrorReason::InvalidLimits,
        );
    }
    let key = Mac256Key::from_slice(&KEY)?;
    for limits in [
        Mac0Limits::new(0, MAX_MAC0_PAYLOAD_BYTES, MAX_MAC0_AAD_BYTES)?,
        Mac0Limits::new(MAX_MAC0_BYTES, 0, MAX_MAC0_AAD_BYTES)?,
    ] {
        let mut input = request(&ENCODED, PAYLOAD, &[]);
        input.limits = limits;
        rejected(
            ReallyMeCrypto.verify_detached_mac0(&key, input),
            Mac0ErrorReason::ResourceLimitExceeded,
        );
    }
    let mut input = request(&ENCODED, PAYLOAD, b"nonempty");
    input.limits = Mac0Limits::new(MAX_MAC0_BYTES, MAX_MAC0_PAYLOAD_BYTES, 0)?;
    rejected(
        ReallyMeCrypto.verify_detached_mac0(&key, input),
        Mac0ErrorReason::ResourceLimitExceeded,
    );
    Ok(())
}

#[test]
fn maximum_payload_and_aad_known_answer_remain_usable() -> Result<(), CryptoError> {
    let payload = Zeroizing::new(vec![0; MAX_MAC0_PAYLOAD_BYTES]);
    let aad = Zeroizing::new(vec![0; MAX_MAC0_AAD_BYTES]);
    let encoded = frame(
        &hex!("a10105"),
        &[0xa0],
        0xf6,
        &hex!("4e6b2eb8370071ad949f790a29ffd78b1e944e4c89a17474f7ef4a8e16a8da02"),
    )?;
    let evidence = verify(&encoded, &payload, &aad)?;
    assert_eq!(evidence.detached_payload().len(), MAX_MAC0_PAYLOAD_BYTES);
    assert_eq!(evidence.external_aad().len(), MAX_MAC0_AAD_BYTES);
    let over = MAX_MAC0_PAYLOAD_BYTES
        .checked_add(1)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    rejected(
        verify(&encoded, &vec![0; over], &aad),
        Mac0ErrorReason::ResourceLimitExceeded,
    );
    let over = MAX_MAC0_AAD_BYTES
        .checked_add(1)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    rejected(
        verify(&encoded, &payload, &vec![0; over]),
        Mac0ErrorReason::ResourceLimitExceeded,
    );
    let over = MAX_MAC0_BYTES
        .checked_add(1)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    rejected(
        verify(&vec![0; over], &[], &[]),
        Mac0ErrorReason::ResourceLimitExceeded,
    );
    Ok(())
}

#[test]
fn exact_encoded_limit_with_unprotected_extension_remains_usable() -> Result<(), CryptoError> {
    // Only the unprotected bucket changes; it is not part of MAC_structure.
    let padding = MAX_MAC0_BYTES
        .checked_sub(46)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    let length = u16::try_from(padding).map_err(|_| CryptoErrorReason::InputTooLarge)?;
    let mut encoded = Zeroizing::new(hex!("8443a10105a1182a59").to_vec());
    encoded.extend_from_slice(&length.to_be_bytes());
    let end = encoded
        .len()
        .checked_add(padding)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    encoded.resize(end, 0);
    encoded.extend_from_slice(&ENCODED[6..]);
    assert_eq!(encoded.len(), MAX_MAC0_BYTES);
    let evidence = verify(&encoded, PAYLOAD, &[])?;
    assert_eq!(evidence.protected_key_id(), None);
    assert_eq!(evidence.encoded_message().len(), MAX_MAC0_BYTES);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn arbitrary_messages_preserve_inputs_when_accepted(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(evidence) = verify(&bytes, PAYLOAD, &[]) {
            prop_assert_eq!(evidence.encoded_message(), bytes.as_slice());
            prop_assert_eq!(evidence.detached_payload(), PAYLOAD);
            prop_assert_eq!(evidence.algorithm(), MacAlgorithm::Hmac256_256);
        }
    }
}
