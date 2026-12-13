// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent SHA-2 known answers, exact inputs and verification boundaries.

use hex_literal::hex;
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DigestAlgorithm, DigestValue, MAX_DIGEST_INPUT_BYTES,
    ReallyMeCrypto, Sha2DigestProvider,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use zeroize::Zeroizing;

const ALGORITHMS: [DigestAlgorithm; 3] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
];
const LONG256: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const LONG512: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

fn check(algorithm: DigestAlgorithm, input: &[u8], expected: &[u8]) -> Result<(), CryptoError> {
    let actual = ReallyMeCrypto.digest(algorithm, input)?;
    assert_eq!(actual.algorithm(), algorithm);
    assert_eq!(actual.as_bytes(), expected);
    let expected = DigestValue::from_slice(algorithm, expected)?;
    ReallyMeCrypto.verify_digest(algorithm, input, &expected)
}

#[test]
fn nist_single_and_two_block_examples_match() -> Result<(), CryptoError> {
    // Direct NIST SHA examples, SHA-256/384/512 one- and two-block samples.
    // Expected digests are retained facts, independent of this provider.
    for (algorithm, input, expected) in [
        (DigestAlgorithm::Sha256, b"abc".as_slice(), hex!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").as_slice()),
        (DigestAlgorithm::Sha256, LONG256, hex!("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1").as_slice()),
        (DigestAlgorithm::Sha384, b"abc".as_slice(), hex!("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7").as_slice()),
        (DigestAlgorithm::Sha384, LONG512, hex!("09330c33 f71147e8 3d192fc7 82cd1b47 53111b17 3b3b05d2 2fa08086 e3b0f712 fcc7c71a 557e2db9 66c3e9fa 91746039").as_slice()),
        (DigestAlgorithm::Sha512, b"abc".as_slice(), hex!("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f").as_slice()),
        (DigestAlgorithm::Sha512, LONG512, hex!("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909").as_slice()),
    ] {
        check(algorithm, input, expected)?;
    }
    Ok(())
}

#[test]
fn empty_input_is_a_valid_hash_input_for_each_algorithm() -> Result<(), CryptoError> {
    // Independently evaluated standard-library hashlib fixtures.
    check(
        DigestAlgorithm::Sha256,
        &[],
        &hex!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    )?;
    check(
        DigestAlgorithm::Sha384,
        &[],
        &hex!(
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        ),
    )?;
    check(
        DigestAlgorithm::Sha512,
        &[],
        &hex!(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        ),
    )?;
    Ok(())
}

#[test]
fn changed_input_and_every_expected_digest_byte_are_rejected() -> Result<(), CryptoError> {
    for algorithm in ALGORITHMS {
        let original = ReallyMeCrypto.digest(algorithm, b"abc")?;
        assert_eq!(
            ReallyMeCrypto
                .verify_digest(algorithm, b"abd", &original)
                .err()
                .map(CryptoError::reason),
            Some(CryptoErrorReason::DigestMismatch)
        );
        for index in 0..algorithm.output_bytes() {
            let mut changed = Zeroizing::new(original.as_bytes().to_vec());
            let byte = changed
                .get_mut(index)
                .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
            *byte ^= 1;
            let expected = DigestValue::from_slice(algorithm, &changed)?;
            assert_eq!(
                ReallyMeCrypto
                    .verify_digest(algorithm, b"abc", &expected)
                    .err()
                    .map(CryptoError::reason),
                Some(CryptoErrorReason::DigestMismatch)
            );
        }
    }
    Ok(())
}

#[test]
fn algorithm_identity_is_checked_before_hashing() -> Result<(), CryptoError> {
    let expected = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, b"abc")?;
    for other in [DigestAlgorithm::Sha384, DigestAlgorithm::Sha512] {
        assert_eq!(
            ReallyMeCrypto
                .verify_digest(other, b"abc", &expected)
                .err()
                .map(CryptoError::reason),
            Some(CryptoErrorReason::DigestAlgorithmMismatch)
        );
    }
    Ok(())
}

#[test]
fn raw_encoding_bytes_are_not_normalized_before_hashing() -> Result<(), CryptoError> {
    // Distinct raw CBOR encodings are different digest inputs. This primitive
    // does not decide a protocol's permitted encodings or reconstruct wrappers.
    check(
        DigestAlgorithm::Sha256,
        &hex!("d81845a161781801"),
        &hex!("74a255415bd0f0c32f9f7eebcbded30832e1ddf4145683d2d011a7cd9ec9de22"),
    )?;
    check(
        DigestAlgorithm::Sha256,
        &hex!("d90018590005a161781801"),
        &hex!("4aa5fb5dd0ac1b0a53fe3f26a79ac26c1cfd8c2087c1bbbcb2025e234e45121c"),
    )?;
    Ok(())
}

#[test]
fn exact_local_limit_matches_independent_expected_hashes() -> Result<(), CryptoError> {
    let input = Zeroizing::new(vec![0; MAX_DIGEST_INPUT_BYTES]);
    for (algorithm, expected) in [
        (DigestAlgorithm::Sha256, hex!("30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58").as_slice()),
        (DigestAlgorithm::Sha384, hex!("3164673a8ac27576ab5fc06b9adc4ce0aca5bd3025384b1cf2128a8795e747c431e882785a0bf8dc70b42995db388575").as_slice()),
        (DigestAlgorithm::Sha512, hex!("d6292685b380e338e025b3415a90fe8f9d39a46e7bdba8cb78c50a338cefca741f69e4e46411c32de1afdedfb268e579a51f81ff85e56f55b0ee7c33fe8c25c9").as_slice()),
    ] {
        check(algorithm, &input, expected)?;
    }
    let over = MAX_DIGEST_INPUT_BYTES
        .checked_add(1)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    let input = Zeroizing::new(vec![0; over]);
    for algorithm in ALGORITHMS {
        assert_eq!(
            ReallyMeCrypto
                .digest(algorithm, &input)
                .err()
                .map(CryptoError::reason),
            Some(CryptoErrorReason::InputTooLarge)
        );
        let expected = DigestValue::from_slice(algorithm, &vec![0; algorithm.output_bytes()])?;
        assert_eq!(
            ReallyMeCrypto
                .verify_digest(algorithm, &input, &expected)
                .err()
                .map(CryptoError::reason),
            Some(CryptoErrorReason::InputTooLarge)
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn arbitrary_bytes_verify_and_changed_fingerprints_fail(
        input in proptest::collection::vec(any::<u8>(), 0..4096), selector in 0_usize..3,
    ) {
        let algorithm = ALGORITHMS[selector];
        let result = ReallyMeCrypto.digest(algorithm, &input);
        prop_assert_eq!(result.as_ref().err().map(|error| error.reason()), None);
        if let Ok(value) = result {
            prop_assert_eq!(ReallyMeCrypto.verify_digest(algorithm, &input, &value).err().map(CryptoError::reason), None);
            let mut changed = Zeroizing::new(value.as_bytes().to_vec());
            if let Some(byte) = changed.last_mut() { *byte ^= 1; }
            let expected = DigestValue::from_slice(algorithm, &changed);
            prop_assert_eq!(expected.as_ref().err().map(|error| error.reason()), None);
            if let Ok(expected) = expected {
                prop_assert_eq!(ReallyMeCrypto.verify_digest(algorithm, &input, &expected).err().map(CryptoError::reason), Some(CryptoErrorReason::DigestMismatch));
            }
        }
    }
}
