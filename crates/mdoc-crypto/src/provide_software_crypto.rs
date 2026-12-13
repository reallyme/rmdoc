// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_aes256_gcm::{
    Aes256GcmKey, Aes256GcmNonce, DecryptRequest, EncryptRequest, decrypt_zeroizing, encrypt,
};
use crypto_hkdf::{DeriveRequest, HkdfInfo, HkdfInputKeyMaterial, HkdfSalt, HkdfSuite, derive};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::protect_ciphertext::ProtectedCiphertext;
use crate::{
    Aes256GcmProvider, Aes256Key, Ciphertext, CryptoError, CryptoErrorReason, GCM_TAG_BYTES,
    GcmNonce, HkdfInput, HkdfSha256Provider, MAX_AAD_BYTES, MAX_CIPHERTEXT_BYTES,
    MAX_HKDF_CONTEXT_BYTES, MAX_PLAINTEXT_BYTES, MAX_SECRET_BYTES, Plaintext, SecretBytes,
};

/// Stateless provider using explicitly enabled published ReallyMe primitives.
///
/// Native and WASM feature lanes may coexist: they use the same primitive
/// semantics. This adapter exposes HKDF-SHA256 and AES-256-GCM operations.
#[derive(Default)]
pub struct ReallyMeCrypto;

impl HkdfSha256Provider for ReallyMeCrypto {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        input: &HkdfInput,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        if N == 0 || N > MAX_SECRET_BYTES {
            return Err(CryptoErrorReason::InvalidOutputLength.into());
        }
        if salt.is_some_and(|bytes| bytes.len() > MAX_HKDF_CONTEXT_BYTES)
            || info.len() > MAX_HKDF_CONTEXT_BYTES
        {
            return Err(CryptoErrorReason::InputTooLarge.into());
        }
        // RFC 5869 sections 2.2–2.3 separate extract salt from expand context.
        // Passing them unchanged preserves the protocol's exact role binding.
        let material = HkdfInputKeyMaterial::from_slice(input.expose_secret());
        let salt = salt.map(HkdfSalt::from_slice);
        let info = HkdfInfo::from_slice(info);
        let output = derive::<N>(&DeriveRequest {
            suite: HkdfSuite::Sha2_256,
            ikm: &material,
            salt: salt.as_ref(),
            info: &info,
        })
        .map_err(|_| CryptoError::new(CryptoErrorReason::KeyDerivationFailed))?;
        SecretBytes::from_slice(output.as_bytes())
    }
}

impl Aes256GcmProvider for ReallyMeCrypto {
    type Key = Aes256Key;

    fn encrypt(
        &self,
        key: &Self::Key,
        nonce: &GcmNonce,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Ciphertext, CryptoError> {
        if plaintext.len() > MAX_PLAINTEXT_BYTES || aad.len() > MAX_AAD_BYTES {
            return Err(CryptoErrorReason::InputTooLarge.into());
        }
        let expected_length = plaintext
            .len()
            .checked_add(GCM_TAG_BYTES)
            .ok_or(CryptoErrorReason::LengthOverflow)?;
        if expected_length > MAX_CIPHERTEXT_BYTES {
            return Err(CryptoErrorReason::InputTooLarge.into());
        }
        let key = provider_key(key)?;
        let nonce = provider_nonce(nonce)?;
        let output = encrypt(&EncryptRequest {
            key: &key,
            nonce,
            aad,
            plaintext,
        })
        .map_err(|_| CryptoError::new(CryptoErrorReason::EncryptionFailed))?;
        let protected = Zeroizing::new(output.into_vec());
        if protected.len() != expected_length {
            return Err(CryptoErrorReason::InvalidProviderOutput.into());
        }
        Ciphertext::from_zeroizing(protected)
            .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidProviderOutput))
    }

    fn decrypt(
        &self,
        key: &Self::Key,
        nonce: &GcmNonce,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Plaintext, CryptoError> {
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES || aad.len() > MAX_AAD_BYTES {
            return Err(CryptoErrorReason::InputTooLarge.into());
        }
        let expected_length = ciphertext
            .len()
            .checked_sub(GCM_TAG_BYTES)
            .ok_or(CryptoErrorReason::InvalidCiphertextLength)?;
        if expected_length > MAX_PLAINTEXT_BYTES {
            return Err(CryptoErrorReason::InputTooLarge.into());
        }
        let ciphertext = ProtectedCiphertext::copy_from_slice(ciphertext)?;
        let key = provider_key(key)?;
        let nonce = provider_nonce(nonce)?;
        // NIST SP 800-38D section 5.2.2 permits plaintext or FAIL. The provider
        // returns plaintext only after tag verification; retain its wiping owner.
        let protected = decrypt_zeroizing(&DecryptRequest {
            key: &key,
            nonce,
            aad,
            ciphertext: ciphertext.get()?,
        })
        .map_err(|_| CryptoError::new(CryptoErrorReason::AuthenticationFailed))?;
        if protected.len() != expected_length {
            return Err(CryptoErrorReason::InvalidProviderOutput.into());
        }
        Plaintext::from_zeroizing(protected)
            .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidProviderOutput))
    }
}

fn provider_key(key: &Aes256Key) -> Result<Aes256GcmKey, CryptoError> {
    Aes256GcmKey::from_slice(key.expose_secret())
        .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidSecretLength))
}

fn provider_nonce(nonce: &GcmNonce) -> Result<Aes256GcmNonce, CryptoError> {
    Aes256GcmNonce::from_slice(nonce.as_bytes())
        .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidNonceLength))
}
