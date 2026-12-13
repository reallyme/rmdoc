// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected fingerprint ownership and backend-independent algorithm boundaries.

use mdoc_crypto::{CryptoError, CryptoErrorReason, DigestAlgorithm, DigestValue};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use zeroize::{Zeroize, ZeroizeOnDrop};

assert_impl_all!(DigestValue: Zeroize, ZeroizeOnDrop, Send, Sync);
assert_not_impl_any!(DigestValue: Clone, Copy, core::fmt::Debug, core::fmt::Display);

const ALGORITHMS: [DigestAlgorithm; 3] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
];

#[test]
fn received_fingerprints_require_exact_algorithm_length() -> Result<(), CryptoError> {
    for algorithm in ALGORITHMS {
        let len = algorithm.output_bytes();
        let bytes = vec![0x42; len];
        let value = DigestValue::from_slice(algorithm, &bytes)?;
        assert_eq!(value.algorithm(), algorithm);
        assert_eq!(value.as_bytes(), bytes);
        let shorter = len
            .checked_sub(1)
            .ok_or(CryptoErrorReason::LengthOverflow)?;
        let longer = len
            .checked_add(1)
            .ok_or(CryptoErrorReason::LengthOverflow)?;
        for input in [vec![], vec![0; shorter], vec![0; longer]] {
            assert_eq!(
                DigestValue::from_slice(algorithm, &input)
                    .err()
                    .map(CryptoError::reason),
                Some(CryptoErrorReason::InvalidDigestLength)
            );
        }
    }
    Ok(())
}

#[test]
fn explicit_zeroization_preserves_type_and_clears_every_byte() -> Result<(), CryptoError> {
    for algorithm in ALGORITHMS {
        let mut value = DigestValue::from_slice(algorithm, &vec![0x42; algorithm.output_bytes()])?;
        value.zeroize();
        assert_eq!(value.algorithm(), algorithm);
        assert_eq!(value.as_bytes().len(), algorithm.output_bytes());
        assert!(value.as_bytes().iter().all(|byte| *byte == 0));
    }
    Ok(())
}
