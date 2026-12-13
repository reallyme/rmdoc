// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_csprng::{OsSecureRandom, SecureRandom};
use zeroize::Zeroize;

use crate::{CryptoError, CryptoErrorReason, EntropySource, P256_SCALAR_BYTES};

/// Adapter from a published ReallyMe secure-random source to candidate entropy.
#[derive(Default)]
pub struct ReallyMeEntropy<R> {
    source: R,
}

impl<R> ReallyMeEntropy<R> {
    /// Inject a secure-random backend without selecting global process state.
    #[must_use]
    pub const fn new(source: R) -> Self {
        Self { source }
    }
}

/// Operating-system entropy adapter for production software key generation.
pub type OsEntropy = ReallyMeEntropy<OsSecureRandom>;

impl<R: SecureRandom> EntropySource for ReallyMeEntropy<R> {
    fn fill_candidate(&mut self, output: &mut [u8; P256_SCALAR_BYTES]) -> Result<(), CryptoError> {
        output.zeroize();
        if self
            .source
            .fill_secure(output, crypto_core::RngOutputKind::Generic)
            .is_err()
        {
            // An entropy backend may have written a prefix before failing.
            // Clear the caller-visible destination before reporting that failure.
            output.zeroize();
            return Err(CryptoErrorReason::EntropyUnavailable.into());
        }
        Ok(())
    }
}
