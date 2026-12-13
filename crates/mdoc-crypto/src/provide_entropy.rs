// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{CryptoError, P256_SCALAR_BYTES};

/// Injected cryptographically secure source for one P-256 scalar candidate.
///
/// Success must fill all 32 bytes with fresh, uniformly distributed entropy.
/// Deterministic sources are suitable only for synthetic tests. Returning an
/// error must never be treated as permission to reuse earlier candidate bytes.
pub trait EntropySource {
    /// Fill a complete fixed-size candidate or report a typed failure.
    ///
    /// # Errors
    /// Returns an entropy failure if a complete secure output cannot be supplied.
    /// Key generation clears partial output even if an implementation fails to.
    fn fill_candidate(&mut self, output: &mut [u8; P256_SCALAR_BYTES]) -> Result<(), CryptoError>;
}
