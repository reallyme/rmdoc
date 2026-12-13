// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    CryptoError, CryptoErrorReason, DigestAlgorithm, DigestValue, MAX_DIGEST_INPUT_BYTES,
    ReallyMeCrypto, Sha2DigestProvider,
};

impl Sha2DigestProvider for ReallyMeCrypto {
    fn digest(&self, algorithm: DigestAlgorithm, input: &[u8]) -> Result<DigestValue, CryptoError> {
        if input.len() > MAX_DIGEST_INPUT_BYTES {
            return Err(CryptoErrorReason::InputTooLarge.into());
        }
        // The selected input span is hashed verbatim. Retain the leaf's protected
        // output owner while importing into our non-cloning fingerprint type.
        match algorithm {
            DigestAlgorithm::Sha256 => {
                let value = crypto_sha256::digest(input);
                DigestValue::from_slice(algorithm, value.as_bytes())
            }
            DigestAlgorithm::Sha384 => {
                let value = crypto_sha2::digest_sha2_384(input);
                DigestValue::from_slice(algorithm, value.as_bytes())
            }
            DigestAlgorithm::Sha512 => {
                let value = crypto_sha2::digest_sha2_512(input);
                DigestValue::from_slice(algorithm, value.as_bytes())
            }
        }
    }

    fn verify_digest(
        &self,
        algorithm: DigestAlgorithm,
        input: &[u8],
        expected: &DigestValue,
    ) -> Result<(), CryptoError> {
        if expected.algorithm() != algorithm {
            return Err(CryptoErrorReason::DigestAlgorithmMismatch.into());
        }
        let actual = self.digest(algorithm, input)?;
        if crypto_constant_time::ct_eq(actual.as_bytes(), expected.as_bytes()) {
            Ok(())
        } else {
            Err(CryptoErrorReason::DigestMismatch.into())
        }
    }
}
