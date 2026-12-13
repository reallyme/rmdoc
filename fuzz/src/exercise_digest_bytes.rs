// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_crypto::{
    CryptoErrorReason, DigestAlgorithm, DigestValue, ReallyMeCrypto, Sha2DigestProvider,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

/// Exercise protected fingerprints, exact-input verification and explicit clearing.
///
/// The first byte chooses the algorithm modulo three; remaining bytes are the
/// digest input. Empty fuzz input selects SHA-256 over an empty byte string.
///
/// # Errors
/// Returns a fixed reason for a failed provider, type, mismatch or cleanup invariant.
pub fn exercise_digest(data: &[u8]) -> Result<(), InvariantError> {
    if data.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let (algorithm, input) = match data.split_first() {
        Some((selector, input)) => (
            match selector % 3 {
                0 => DigestAlgorithm::Sha256,
                1 => DigestAlgorithm::Sha384,
                _ => DigestAlgorithm::Sha512,
            },
            input,
        ),
        None => (DigestAlgorithm::Sha256, &[][..]),
    };
    let mut value = ReallyMeCrypto
        .digest(algorithm, input)
        .map_err(|_| InvariantReason::ProviderFailure)?;
    if value.algorithm() != algorithm || value.as_bytes().len() != algorithm.output_bytes() {
        return Err(InvariantReason::ByteLimit.into());
    }
    ReallyMeCrypto
        .verify_digest(algorithm, input, &value)
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let mut changed = Zeroizing::new(value.as_bytes().to_vec());
    let byte = changed.last_mut().ok_or(InvariantReason::InvalidSchema)?;
    *byte ^= 1;
    let expected =
        DigestValue::from_slice(algorithm, &changed).map_err(|_| InvariantReason::InvalidSchema)?;
    if ReallyMeCrypto
        .verify_digest(algorithm, input, &expected)
        .err()
        .map(|error| error.reason())
        != Some(CryptoErrorReason::DigestMismatch)
    {
        return Err(InvariantReason::ProviderFailure.into());
    }
    value.zeroize();
    if value.as_bytes().iter().any(|byte| *byte != 0) {
        return Err(InvariantReason::Cleanup.into());
    }
    Ok(())
}
