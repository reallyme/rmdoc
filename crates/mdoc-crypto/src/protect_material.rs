// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use secrecy::{ExposeSecret, SecretSlice};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    AES256_KEY_BYTES, CryptoError, CryptoErrorReason, GCM_NONCE_BYTES, MAX_HKDF_INPUT_BYTES,
    MAX_SECRET_BYTES,
};

fn copy_secret(input: &[u8]) -> Result<SecretSlice<u8>, CryptoError> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(input.len())
        .map_err(|_| CryptoError::new(CryptoErrorReason::AllocationFailed))?;
    // A boxed slice may shrink excess capacity. Require exact capacity before
    // copying secrets so conversion cannot leave an unwiped old allocation.
    if bytes.capacity() != input.len() {
        return Err(CryptoErrorReason::AllocationFailed.into());
    }
    bytes.extend_from_slice(input);
    let boxed = core::mem::take(&mut *bytes).into_boxed_slice();
    Ok(SecretSlice::new(boxed))
}

/// A fixed-length, non-cloning secret owner with explicit exposure.
///
/// Secret buffers zeroize on drop. Copies retained by a caller, compiler, or
/// external provider are outside this owner's destruction boundary.
#[derive(ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize> {
    secret: SecretSlice<u8>,
}

impl<const N: usize> SecretBytes<N> {
    /// Import exactly `N` bytes into protected, fallibly reserved storage.
    ///
    /// # Errors
    /// Returns an invalid secret length for empty, mismatched, or excessive
    /// input, or allocation failure if protected storage cannot be reserved.
    pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {
        if N == 0 || N > MAX_SECRET_BYTES || input.len() != N {
            return Err(CryptoErrorReason::InvalidSecretLength.into());
        }
        Ok(Self {
            secret: copy_secret(input)?,
        })
    }
}

impl<const N: usize> ExposeSecret<[u8]> for SecretBytes<N> {
    fn expose_secret(&self) -> &[u8] {
        self.secret.expose_secret()
    }
}

/// Nonempty HKDF input material in a secrecy owner.
///
/// Nonemptiness and the byte cap are local policy; they do not redefine HKDF.
#[derive(ZeroizeOnDrop)]
pub struct HkdfInput {
    secret: SecretSlice<u8>,
}

impl HkdfInput {
    /// Import bounded input material into protected storage.
    ///
    /// # Errors
    /// Returns invalid secret length for empty/oversized input or allocation
    /// failure if protected storage cannot be reserved.
    pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {
        if input.is_empty() || input.len() > MAX_HKDF_INPUT_BYTES {
            return Err(CryptoErrorReason::InvalidSecretLength.into());
        }
        Ok(Self {
            secret: copy_secret(input)?,
        })
    }
}

impl ExposeSecret<[u8]> for HkdfInput {
    fn expose_secret(&self) -> &[u8] {
        self.secret.expose_secret()
    }
}

/// An AES-256 key, distinct from generic derived material and input material.
#[derive(ZeroizeOnDrop)]
pub struct Aes256Key {
    material: SecretBytes<AES256_KEY_BYTES>,
}

impl Aes256Key {
    /// Import one AES-256 key into a non-cloning secret owner.
    ///
    /// # Errors
    /// Returns invalid secret length unless input contains exactly 32 bytes,
    /// or allocation failure if protected storage cannot be reserved.
    pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            material: SecretBytes::from_slice(input)?,
        })
    }

    /// Assign derived material to the AES role without copying key bytes.
    #[must_use]
    pub fn from_derived(material: SecretBytes<AES256_KEY_BYTES>) -> Self {
        Self { material }
    }
}

impl ExposeSecret<[u8]> for Aes256Key {
    fn expose_secret(&self) -> &[u8] {
        self.material.expose_secret()
    }
}

/// A 96-bit GCM nonce owner; construction establishes length, not uniqueness.
///
/// NIST SP 800-38D section 8 requires uniqueness for each encryption key. The
/// protocol's session state must enforce it before invoking the provider.
#[derive(ZeroizeOnDrop)]
pub struct GcmNonce {
    bytes: Zeroizing<[u8; GCM_NONCE_BYTES]>,
}

impl GcmNonce {
    /// Preserve one 96-bit nonce without establishing any session role.
    ///
    /// # Errors
    /// Returns invalid nonce length unless input contains exactly 12 bytes.
    pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {
        if input.len() != GCM_NONCE_BYTES {
            return Err(CryptoErrorReason::InvalidNonceLength.into());
        }
        let mut bytes = Zeroizing::new([0; GCM_NONCE_BYTES]);
        bytes.copy_from_slice(input);
        Ok(Self { bytes })
    }

    /// Borrow the nonce for a provider operation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; GCM_NONCE_BYTES] {
        &self.bytes
    }
}
