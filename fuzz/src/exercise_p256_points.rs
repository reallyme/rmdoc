// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_crypto::{
    CryptoError, CryptoErrorReason, EntropySource, P256KeyAgreementProvider, ReallyMeCrypto,
};
use secrecy::ExposeSecret;

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

/// Exercise point parsing and scalar-one agreement against the validated x.
///
/// # Errors
/// Returns a fixed reason for unexpected failures or unstable validated points.
pub fn exercise_p256_points(data: &[u8]) -> Result<(), InvariantError> {
    if data.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    match ReallyMeCrypto.parse_public_key(data) {
        Ok(point) => {
            let normalized = ReallyMeCrypto
                .parse_public_key(point.as_sec1_uncompressed())
                .map_err(|_| InvariantReason::ValidatedPoint)?;
            if normalized.as_sec1_uncompressed() != point.as_sec1_uncompressed() {
                return Err(InvariantReason::ValidatedPoint.into());
            }
            let pair = ReallyMeCrypto
                .generate_key_pair(&mut ScalarOne)
                .map_err(|_| InvariantReason::ProviderFailure)?;
            let secret = ReallyMeCrypto
                .derive_shared_secret(&pair, &point)
                .map_err(|_| InvariantReason::ProviderFailure)?;
            // Multiplication by one leaves the validated finite point unchanged.
            // Compare the entire field encoding; zero and leading zeros remain.
            let end = 1usize
                .checked_add(mdoc_crypto::P256_SCALAR_BYTES)
                .ok_or(InvariantReason::InvalidSchema)?;
            let x = point
                .as_sec1_uncompressed()
                .get(1..end)
                .ok_or(InvariantReason::InvalidSchema)?;
            if secret.expose_secret() != x {
                return Err(InvariantReason::AgreementSecret.into());
            }
        }
        Err(error) => match error.reason() {
            CryptoErrorReason::InvalidPublicKeyEncoding | CryptoErrorReason::InvalidPublicKey => {}
            _ => return Err(InvariantReason::ProviderFailure.into()),
        },
    }
    Ok(())
}

struct ScalarOne;
impl EntropySource for ScalarOne {
    fn fill_candidate(&mut self, output: &mut [u8; 32]) -> Result<(), CryptoError> {
        output.fill(0);
        let last = output
            .last_mut()
            .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
        *last = 1;
        Ok(())
    }
}
