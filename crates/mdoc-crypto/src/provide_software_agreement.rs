// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_agreement::prime_groups::PrimeGroup;
use crypto_p256::{compress_p256, decompress_p256, generate_p256_keypair_from_secret_key};
use secrecy::ExposeSecret;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CryptoError, CryptoErrorReason, EntropySource, HkdfInput, MAX_P256_KEYGEN_ATTEMPTS,
    P256_COMPRESSED_BYTES, P256_SCALAR_BYTES, P256_UNCOMPRESSED_BYTES, P256KeyAgreementProvider,
    P256KeyPair, P256PublicKey, ReallyMeCrypto, SecretBytes,
};

const SEC1_COMPRESSED_EVEN: u8 = 0x02;
const SEC1_COMPRESSED_ODD: u8 = 0x03;
const SEC1_UNCOMPRESSED: u8 = 0x04;

impl P256KeyAgreementProvider for ReallyMeCrypto {
    type PublicKey = P256PublicKey;
    type KeyPair = P256KeyPair;

    fn generate_key_pair(
        &self,
        entropy: &mut dyn EntropySource,
    ) -> Result<Self::KeyPair, CryptoError> {
        let mut candidate = Zeroizing::new([0; P256_SCALAR_BYTES]);
        // NIST SP 800-56A Rev. 3 section 5.6.1.2.2 permits testing random
        // candidates. Delegate scalar validity to the primitive rather than
        // reducing bytes modulo the order, which would bias the distribution.
        for _ in 0..MAX_P256_KEYGEN_ATTEMPTS {
            candidate.zeroize();
            entropy
                .fill_candidate(&mut candidate)
                .map_err(|_| CryptoError::new(CryptoErrorReason::EntropyUnavailable))?;
            let (public, _returned_secret) = match generate_p256_keypair_from_secret_key(&candidate)
            {
                Ok(pair) => pair,
                Err(crypto_core::CryptoError::PRIMITIVE_INVALID_KEY) => continue,
                Err(_) => return Err(CryptoErrorReason::KeyGenerationFailed.into()),
            };
            let public = Zeroizing::new(public);
            let public = self
                .parse_public_key(&public)
                .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidProviderOutput))?;
            // Keep our validated candidate; the primitive's protected duplicate
            // is cleared independently. No private-scalar export is exposed.
            let secret = SecretBytes::from_slice(candidate.as_ref())?;
            return Ok(P256KeyPair { secret, public });
        }
        Err(CryptoErrorReason::KeyGenerationExhausted.into())
    }

    fn parse_public_key(&self, encoded: &[u8]) -> Result<P256PublicKey, CryptoError> {
        // Validate the curve point before ECDH (NIST SP 800-56A Rev. 3
        // section 5.6.2.3.3). This selected SEC1 profile excludes infinity and
        // hybrid encodings. The provider checks coordinates and curve membership.
        let uncompressed = match (encoded.len(), encoded.first().copied()) {
            (P256_COMPRESSED_BYTES, Some(SEC1_COMPRESSED_EVEN | SEC1_COMPRESSED_ODD)) => {
                Zeroizing::new(
                    decompress_p256(encoded)
                        .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidPublicKey))?,
                )
            }
            (P256_UNCOMPRESSED_BYTES, Some(SEC1_UNCOMPRESSED)) => {
                let compressed = Zeroizing::new(
                    compress_p256(encoded)
                        .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidPublicKey))?,
                );
                Zeroizing::new(
                    decompress_p256(&compressed)
                        .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidProviderOutput))?,
                )
            }
            _ => return Err(CryptoErrorReason::InvalidPublicKeyEncoding.into()),
        };
        let source = <&[u8; P256_UNCOMPRESSED_BYTES]>::try_from(uncompressed.as_slice())
            .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidProviderOutput))?;
        let mut bytes = Zeroizing::new([0; P256_UNCOMPRESSED_BYTES]);
        bytes.copy_from_slice(source);
        Ok(P256PublicKey { bytes })
    }

    fn derive_shared_secret(
        &self,
        key_pair: &Self::KeyPair,
        peer: &P256PublicKey,
    ) -> Result<HkdfInput, CryptoError> {
        // SP 800-56A Rev. 3 section 5.7.1.2 encodes a finite point's x,
        // including zero; only the identity is excluded. Use Crypto's protected
        // scalar/point owners as the primary primitive, with no substitution.
        let key = PrimeGroup::NistP256
            .scalar(key_pair.secret.expose_secret())
            .map_err(|_| CryptoError::new(CryptoErrorReason::KeyAgreementFailed))?;
        let public = key
            .public_element()
            .map_err(|_| CryptoError::new(CryptoErrorReason::KeyAgreementFailed))?;
        if public.encoding() != key_pair.public.as_sec1_uncompressed() {
            return Err(CryptoErrorReason::InvalidProviderOutput.into());
        }
        let peer = PrimeGroup::NistP256
            .element(peer.as_sec1_uncompressed())
            .map_err(|_| CryptoError::new(CryptoErrorReason::KeyAgreementFailed))?;
        let point = key
            .multiply(&peer)
            .map_err(|_| CryptoError::new(CryptoErrorReason::KeyAgreementFailed))?;
        let shared = point
            .agreement_secret()
            .map_err(|_| CryptoError::new(CryptoErrorReason::KeyAgreementFailed))?;
        if shared.expose_secret().len() != P256_SCALAR_BYTES {
            return Err(CryptoErrorReason::InvalidProviderOutput.into());
        }
        HkdfInput::from_slice(shared.expose_secret())
    }
}
