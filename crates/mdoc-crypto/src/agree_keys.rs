// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    CryptoError, EntropySource, HkdfInput, P256_SCALAR_BYTES, P256_UNCOMPRESSED_BYTES, SecretBytes,
};

/// A provider-validated P-256 point in normalized uncompressed SEC1 form.
///
/// This mathematical point is for arithmetic and key export. Protocol owners
/// must separately retain the received COSE/transcript bytes; normalization
/// cannot replace bytes that a signature, MAC, or transcript digest binds.
#[derive(ZeroizeOnDrop)]
pub struct P256PublicKey {
    pub(crate) bytes: Zeroizing<[u8; P256_UNCOMPRESSED_BYTES]>,
}

impl P256PublicKey {
    /// Borrow the normalized SEC1 representation without proving issuer trust.
    #[must_use]
    pub fn as_sec1_uncompressed(&self) -> &[u8; P256_UNCOMPRESSED_BYTES] {
        &self.bytes
    }
}

/// Provider-owned validated point; implementations must enforce curve membership.
///
/// A separate associated type lets platform adapters own validated points without
/// importing a software backend merely to construct this crate's software type.
pub trait P256AgreementPublicKey: ZeroizeOnDrop {
    /// Borrow the validated point in uncompressed SEC1 form.
    fn as_sec1_uncompressed(&self) -> &[u8; P256_UNCOMPRESSED_BYTES];
}

impl P256AgreementPublicKey for P256PublicKey {
    fn as_sec1_uncompressed(&self) -> &[u8; P256_UNCOMPRESSED_BYTES] {
        &self.bytes
    }
}

/// Protected software ephemeral key pair with no private-scalar export API.
#[derive(ZeroizeOnDrop)]
pub struct P256KeyPair {
    pub(crate) secret: SecretBytes<P256_SCALAR_BYTES>,
    pub(crate) public: P256PublicKey,
}

/// Protected key pair or platform handle exposing only its validated public point.
pub trait P256AgreementKey: ZeroizeOnDrop {
    /// Validated point owner used by this backend.
    type PublicKey: P256AgreementPublicKey;

    /// Borrow the public key associated with this private key owner.
    fn public_key(&self) -> &Self::PublicKey;
}

impl P256AgreementKey for P256KeyPair {
    type PublicKey = P256PublicKey;

    fn public_key(&self) -> &P256PublicKey {
        &self.public
    }
}

/// Injected P-256 public-point validation, ephemeral generation, and raw ECDH.
///
/// The raw result is input to the protocol's KDF, not an AES key or evidence
/// of issuer authentication, session binding, or a live holder.
pub trait P256KeyAgreementProvider {
    /// Point ownership and validation boundary for this backend.
    type PublicKey: P256AgreementPublicKey;

    /// Protected software key pair or an explicitly owned backend key handle.
    type KeyPair: P256AgreementKey<PublicKey = Self::PublicKey>;

    /// Generate a fresh pair from secure injected entropy with bounded retries.
    ///
    /// # Errors
    /// Returns typed entropy, allocation, generation, or work-limit failures.
    fn generate_key_pair(
        &self,
        entropy: &mut dyn EntropySource,
    ) -> Result<Self::KeyPair, CryptoError>;

    /// Validate a compressed or uncompressed SEC1 P-256 public point.
    ///
    /// # Errors
    /// Returns an encoding failure or invalid-point reason for rejected input.
    fn parse_public_key(&self, encoded: &[u8]) -> Result<Self::PublicKey, CryptoError>;

    /// Compute raw ECDH into a protected HKDF input owner.
    ///
    /// # Errors
    /// Returns typed key-agreement, allocation, or provider-contract failures.
    fn derive_shared_secret(
        &self,
        key_pair: &Self::KeyPair,
        peer: &Self::PublicKey,
    ) -> Result<HkdfInput, CryptoError>;
}
