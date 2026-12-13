// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent P-256 known answers, hostile points, and entropy failure boundaries.

use crypto_agreement::prime_groups::{GroupElement, GroupScalar};
use crypto_core::{CryptoError as BackendError, RngOutputKind};
use crypto_csprng::SecureRandom;
use hex_literal::hex;
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, EntropySource, HkdfSha256Provider, MAX_P256_KEYGEN_ATTEMPTS,
    OsEntropy, P256_SCALAR_BYTES, P256AgreementKey, P256KeyAgreementProvider, P256KeyPair,
    P256PublicKey, ReallyMeCrypto, ReallyMeEntropy,
};
use proptest::prelude::{ProptestConfig, Strategy, any, prop_assert_eq, proptest};
use secrecy::ExposeSecret;
use static_assertions::{assert_impl_all, assert_not_impl_any};
use zeroize::{ZeroizeOnDrop, Zeroizing};

// RFC 5903 section 8.1 supplies both scalar/public pairs and the raw shared x.
const INITIATOR: [u8; 32] =
    hex!("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
const RESPONDER: [u8; 32] =
    hex!("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53");
const INITIATOR_PUBLIC: [u8; 65] = hex!(
    "04 DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180
    5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3"
);
const RESPONDER_PUBLIC: [u8; 65] = hex!(
    "04 D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63
    56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB"
);
const COMPRESSED_RESPONDER: [u8; 33] =
    hex!("03 D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63");
const SHARED: [u8; 32] = hex!("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");

assert_impl_all!(P256KeyPair: ZeroizeOnDrop, Send, Sync);
assert_impl_all!(P256PublicKey: ZeroizeOnDrop, Send, Sync);
assert_not_impl_any!(P256KeyPair: Clone, Copy, core::fmt::Debug, core::fmt::Display, ExposeSecret<[u8]>);
assert_not_impl_any!(P256PublicKey: Clone, Copy, core::fmt::Debug, core::fmt::Display);
assert_impl_all!(GroupScalar: ZeroizeOnDrop, Send, Sync);
assert_impl_all!(GroupElement: ZeroizeOnDrop, Send, Sync);
assert_not_impl_any!(GroupScalar: Clone, Copy, core::fmt::Debug, core::fmt::Display);
assert_not_impl_any!(GroupElement: Clone, Copy, core::fmt::Debug, core::fmt::Display);

struct Candidates {
    scalar: Zeroizing<[u8; 32]>,
    invalid_remaining: usize,
    calls: usize,
    invalid_byte: u8,
    fail: bool,
}

impl Candidates {
    fn new(scalar: [u8; 32], invalid_remaining: usize, invalid_byte: u8) -> Self {
        Self {
            scalar: Zeroizing::new(scalar),
            invalid_remaining,
            calls: 0,
            invalid_byte,
            fail: false,
        }
    }
}

impl EntropySource for Candidates {
    fn fill_candidate(&mut self, output: &mut [u8; 32]) -> Result<(), CryptoError> {
        // Key generation must clear even a previous invalid candidate before
        // reusing the destination, independent of the source's behavior.
        assert_eq!(output, &[0; 32]);
        self.calls = self
            .calls
            .checked_add(1)
            .ok_or(CryptoErrorReason::LengthOverflow)?;
        if self.fail {
            output[..8].fill(0x55);
            return Err(CryptoErrorReason::EntropyUnavailable.into());
        }
        if self.invalid_remaining != 0 {
            self.invalid_remaining = self
                .invalid_remaining
                .checked_sub(1)
                .ok_or(CryptoErrorReason::LengthOverflow)?;
            output.fill(self.invalid_byte);
        } else {
            output.copy_from_slice(self.scalar.as_ref());
        }
        Ok(())
    }
}

#[test]
fn rfc5903_public_keys_and_shared_secret_match() -> Result<(), CryptoError> {
    let mut initiator_source = Candidates::new(INITIATOR, 0, 0);
    let mut responder_source = Candidates::new(RESPONDER, 0, 0);
    let initiator = ReallyMeCrypto.generate_key_pair(&mut initiator_source)?;
    let responder = ReallyMeCrypto.generate_key_pair(&mut responder_source)?;
    assert_eq!(
        initiator.public_key().as_sec1_uncompressed(),
        &INITIATOR_PUBLIC
    );
    assert_eq!(
        responder.public_key().as_sec1_uncompressed(),
        &RESPONDER_PUBLIC
    );
    for secret in [
        ReallyMeCrypto.derive_shared_secret(&initiator, responder.public_key())?,
        ReallyMeCrypto.derive_shared_secret(&responder, initiator.public_key())?,
    ] {
        assert_eq!(secret.expose_secret(), &SHARED);
    }
    assert_eq!(initiator_source.calls, 1);
    assert_eq!(responder_source.calls, 1);
    Ok(())
}

#[test]
fn compressed_and_uncompressed_points_produce_the_same_secret() -> Result<(), CryptoError> {
    let compressed = ReallyMeCrypto.parse_public_key(&COMPRESSED_RESPONDER)?;
    let uncompressed = ReallyMeCrypto.parse_public_key(&RESPONDER_PUBLIC)?;
    assert_eq!(compressed.as_sec1_uncompressed(), &RESPONDER_PUBLIC);
    let pair = ReallyMeCrypto.generate_key_pair(&mut Candidates::new(INITIATOR, 0, 0))?;
    for point in [compressed, uncompressed] {
        assert_eq!(
            ReallyMeCrypto
                .derive_shared_secret(&pair, &point)?
                .expose_secret(),
            &SHARED
        );
    }
    Ok(())
}

#[test]
fn finite_zero_x_coordinates_are_preserved_in_both_sec1_representations() -> Result<(), CryptoError>
{
    // Scalar one and a valid x=0 point yield the 32-byte zero field encoding.
    // The group-order-minus-one case yields its negation with the same x. These
    // are finite points, unlike the forbidden identity encoding exercised below.
    let mut one = [0u8; P256_SCALAR_BYTES];
    one[P256_SCALAR_BYTES - 1] = 1;
    let inverse = hex!("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550");
    for scalar in [one, inverse] {
        let pair = ReallyMeCrypto.generate_key_pair(&mut Candidates::new(scalar, 0, 0))?;
        for parity in [2u8, 3] {
            let mut compressed = [0u8; mdoc_crypto::P256_COMPRESSED_BYTES];
            compressed[0] = parity;
            let point = ReallyMeCrypto.parse_public_key(&compressed)?;
            let full = ReallyMeCrypto.parse_public_key(point.as_sec1_uncompressed())?;
            for peer in [&point, &full] {
                let shared = ReallyMeCrypto.derive_shared_secret(&pair, peer)?;
                assert_eq!(shared.expose_secret(), &[0u8; P256_SCALAR_BYTES]);
                let key = ReallyMeCrypto.derive_hkdf_sha256::<32>(
                    &shared,
                    Some(&[0x14u8; 32]),
                    b"SKReader",
                )?;
                assert_eq!(
                    key.expose_secret(),
                    &hex!("ffcf9920196c429c0922dc5d5eaa46a2a9fedc5075d8b3a3895826b16ce8dcbc")
                );
            }
        }
    }
    Ok(())
}

#[test]
fn zero_and_out_of_range_candidates_are_rejected_before_success() -> Result<(), CryptoError> {
    for byte in [0, 0xff] {
        let mut source = Candidates::new(INITIATOR, 2, byte);
        let pair = ReallyMeCrypto.generate_key_pair(&mut source)?;
        assert_eq!(source.calls, 3);
        assert_eq!(pair.public_key().as_sec1_uncompressed(), &INITIATOR_PUBLIC);
    }
    Ok(())
}

#[test]
fn retry_cap_is_finite_and_last_permitted_attempt_succeeds() -> Result<(), CryptoError> {
    let preceding = MAX_P256_KEYGEN_ATTEMPTS
        .checked_sub(1)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    let mut last_success = Candidates::new(INITIATOR, preceding, 0);
    let pair = ReallyMeCrypto.generate_key_pair(&mut last_success)?;
    assert_eq!(last_success.calls, MAX_P256_KEYGEN_ATTEMPTS);
    assert_eq!(pair.public_key().as_sec1_uncompressed(), &INITIATOR_PUBLIC);
    for byte in [0, 0xff] {
        let mut exhausted = Candidates::new(INITIATOR, MAX_P256_KEYGEN_ATTEMPTS, byte);
        assert_eq!(
            ReallyMeCrypto
                .generate_key_pair(&mut exhausted)
                .err()
                .map(CryptoError::reason),
            Some(CryptoErrorReason::KeyGenerationExhausted)
        );
        assert_eq!(exhausted.calls, MAX_P256_KEYGEN_ATTEMPTS);
    }
    Ok(())
}

#[test]
fn entropy_failure_does_not_retry_partial_output() {
    let mut source = Candidates::new(INITIATOR, 0, 0);
    source.fail = true;
    assert_eq!(
        ReallyMeCrypto
            .generate_key_pair(&mut source)
            .err()
            .map(CryptoError::reason),
        Some(CryptoErrorReason::EntropyUnavailable)
    );
    assert_eq!(source.calls, 1);
}

struct PartialFailure;

impl SecureRandom for PartialFailure {
    fn fill_secure(&mut self, output: &mut [u8], kind: RngOutputKind) -> Result<(), BackendError> {
        assert_eq!(kind, RngOutputKind::Generic);
        assert!(output.iter().all(|byte| *byte == 0));
        output[..8].fill(0x55);
        Err(BackendError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    }
}

#[test]
fn rng_adapter_clears_partial_failure_before_returning() {
    let mut adapter = ReallyMeEntropy::new(PartialFailure);
    let mut output = Zeroizing::new([0x42; P256_SCALAR_BYTES]);
    assert_eq!(
        adapter
            .fill_candidate(&mut output)
            .err()
            .map(CryptoError::reason),
        Some(CryptoErrorReason::EntropyUnavailable)
    );
    assert_eq!(*output, [0; P256_SCALAR_BYTES]);
}

#[test]
fn operating_system_entropy_adapter_can_generate_a_valid_pair() -> Result<(), CryptoError> {
    let pair = ReallyMeCrypto.generate_key_pair(&mut OsEntropy::default())?;
    let checked = ReallyMeCrypto.parse_public_key(pair.public_key().as_sec1_uncompressed())?;
    assert_eq!(
        checked.as_sec1_uncompressed(),
        pair.public_key().as_sec1_uncompressed()
    );
    Ok(())
}

#[test]
fn malformed_sec1_shapes_are_rejected() {
    for input in [
        vec![],
        vec![0],
        vec![2; 32],
        vec![2; 34],
        vec![4; 64],
        vec![4; 66],
        vec![6; 65],
        vec![7; 65],
        vec![0; 33],
        vec![4; 97],
        vec![0xff; 4096],
    ] {
        assert_eq!(
            ReallyMeCrypto
                .parse_public_key(&input)
                .err()
                .map(CryptoError::reason),
            Some(CryptoErrorReason::InvalidPublicKeyEncoding)
        );
    }
}

#[test]
fn off_curve_and_out_of_field_coordinates_are_rejected() {
    let mut origin = [0; 65];
    origin[0] = 4;
    let mut outside = [0xff; 33];
    outside[0] = 3;
    for input in [origin.as_slice(), outside.as_slice()] {
        assert_eq!(
            ReallyMeCrypto
                .parse_public_key(input)
                .err()
                .map(CryptoError::reason),
            Some(CryptoErrorReason::InvalidPublicKey)
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn hostile_point_bytes_are_rejected_or_normalized(bytes in proptest::prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..128),
        any::<[u8; 33]>().prop_map(|mut bytes| { bytes[0] = 2 | (bytes[0] & 1); bytes.to_vec() }),
        any::<[u8; 65]>().prop_map(|mut bytes| { bytes[0] = 4; bytes.to_vec() }),
    ]) {
        if let Ok(point) = ReallyMeCrypto.parse_public_key(&bytes) {
            let normalized = ReallyMeCrypto.parse_public_key(point.as_sec1_uncompressed());
            prop_assert_eq!(normalized.ok().map(|value| *value.as_sec1_uncompressed()),
                Some(*point.as_sec1_uncompressed()));
        }
    }
}
