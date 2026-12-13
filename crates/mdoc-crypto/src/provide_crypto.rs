// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::SensitiveBytes;
use zeroize::ZeroizeOnDrop;

use crate::{
    CryptoError, GcmNonce, HkdfInput, MAX_CIPHERTEXT_BYTES, MAX_PLAINTEXT_BYTES, SecretBytes,
};

/// Protected storage for ciphertext and a complete authentication tag.
pub type Ciphertext = SensitiveBytes<MAX_CIPHERTEXT_BYTES>;
/// Protected plaintext storage used by provider operations.
///
/// Storage ownership is not an authentication receipt. The decrypt operation's
/// contract requires verification before it returns this buffer.
pub type Plaintext = SensitiveBytes<MAX_PLAINTEXT_BYTES>;

/// Injected SHA-256 HKDF extract-and-expand operation.
pub trait HkdfSha256Provider {
    /// Derive `N` bytes using the supplied salt and context without altering them.
    ///
    /// Protocol code supplies the correct transcript digest and role label;
    /// this boundary does not invent a domain prefix or session transcript.
    ///
    /// # Errors
    /// Returns typed length/resource failures or key derivation failure.
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        input: &HkdfInput,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError>;
}

/// Injected AES-256-GCM operations with fixed 96-bit nonces and 128-bit tags.
///
/// Implementations must authenticate before exposing plaintext, enforce the
/// published local limits, and return protected outputs. The session layer
/// owns nonce uniqueness, message counters, direction, and failure/termination
/// transitions. An associated key type permits a backend to own an opaque
/// platform handle rather than expose raw key bytes.
pub trait Aes256GcmProvider {
    /// Protected key or platform key-handle owner for this backend.
    type Key: ZeroizeOnDrop;

    /// Encrypt once using a nonce already authorized by the session state.
    ///
    /// # Errors
    /// Returns typed input/resource failures or encryption failure.
    fn encrypt(
        &self,
        key: &Self::Key,
        nonce: &GcmNonce,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Ciphertext, CryptoError>;

    /// Authenticate and decrypt `ciphertext || tag` without leaking failed output.
    ///
    /// # Errors
    /// Returns typed input/resource failures or authentication failure.
    fn decrypt(
        &self,
        key: &Self::Key,
        nonce: &GcmNonce,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Plaintext, CryptoError>;
}
