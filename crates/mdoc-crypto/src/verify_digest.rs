// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    CryptoError, CryptoErrorReason, SHA256_DIGEST_BYTES, SHA384_DIGEST_BYTES, SHA512_DIGEST_BYTES,
};

/// Exact supported SHA-2 algorithm, independent of any document/profile policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-256, with a 32-byte output.
    Sha256,
    /// SHA-384, with a 48-byte output.
    Sha384,
    /// SHA-512, with a 64-byte output.
    Sha512,
}

impl DigestAlgorithm {
    /// Return the exact digest size in bytes.
    #[must_use]
    pub const fn output_bytes(self) -> usize {
        match self {
            Self::Sha256 => SHA256_DIGEST_BYTES,
            Self::Sha384 => SHA384_DIGEST_BYTES,
            Self::Sha512 => SHA512_DIGEST_BYTES,
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
enum DigestStorage {
    Sha256(Zeroizing<[u8; SHA256_DIGEST_BYTES]>),
    Sha384(Zeroizing<[u8; SHA384_DIGEST_BYTES]>),
    Sha512(Zeroizing<[u8; SHA512_DIGEST_BYTES]>),
}

/// Protected computed or received fingerprint bytes, not verification evidence.
///
/// A fingerprint may correlate disclosed data, so it is neither printable nor
/// implicitly copyable. Owned bytes clear on drop; callers own explicit copies.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DigestValue {
    value: DigestStorage,
}

impl DigestValue {
    /// Import exactly the selected digest length into protected stack storage.
    ///
    /// # Errors
    /// Returns `InvalidDigestLength` for any length inconsistent with the algorithm.
    pub fn from_slice(algorithm: DigestAlgorithm, bytes: &[u8]) -> Result<Self, CryptoError> {
        let value = match algorithm {
            DigestAlgorithm::Sha256 => DigestStorage::Sha256(copy_exact(bytes)?),
            DigestAlgorithm::Sha384 => DigestStorage::Sha384(copy_exact(bytes)?),
            DigestAlgorithm::Sha512 => DigestStorage::Sha512(copy_exact(bytes)?),
        };
        Ok(Self { value })
    }

    /// Return the algorithm identifying these bytes.
    #[must_use]
    pub const fn algorithm(&self) -> DigestAlgorithm {
        match &self.value {
            DigestStorage::Sha256(_) => DigestAlgorithm::Sha256,
            DigestStorage::Sha384(_) => DigestAlgorithm::Sha384,
            DigestStorage::Sha512(_) => DigestAlgorithm::Sha512,
        }
    }

    /// Borrow the exact fingerprint bytes without adding verification semantics.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.value {
            DigestStorage::Sha256(value) => value.as_slice(),
            DigestStorage::Sha384(value) => value.as_slice(),
            DigestStorage::Sha512(value) => value.as_slice(),
        }
    }
}

fn copy_exact<const N: usize>(input: &[u8]) -> Result<Zeroizing<[u8; N]>, CryptoError> {
    if input.len() != N {
        return Err(CryptoErrorReason::InvalidDigestLength.into());
    }
    let mut bytes = Zeroizing::new([0; N]);
    bytes.copy_from_slice(input);
    Ok(bytes)
}

/// Injected SHA-2 digest and constant-time expected-digest verification.
///
/// Implementations hash exact supplied bytes, enforce the local one-shot work
/// cap, and protect owned digest output. Verification first rejects an algorithm
/// mismatch, then compares equal-length bytes through a constant-time primitive.
/// Protocol code owns the signed expected value and chooses the correct input
/// span; these operations do not parse, normalize, or authenticate a document.
pub trait Sha2DigestProvider {
    /// Compute the selected hash of the exact borrowed input, including empty input.
    ///
    /// # Errors
    /// Returns a local byte/work-limit failure or fixed provider failure.
    fn digest(&self, algorithm: DigestAlgorithm, input: &[u8]) -> Result<DigestValue, CryptoError>;

    /// Verify exact input bytes against a protected expected fingerprint.
    ///
    /// # Errors
    /// Returns algorithm mismatch, input-limit, provider, or digest-mismatch reasons.
    fn verify_digest(
        &self,
        algorithm: DigestAlgorithm,
        input: &[u8],
        expected: &DigestValue,
    ) -> Result<(), CryptoError>;
}
