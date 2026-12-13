// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Count sensitive operations while delegating every cryptographic result.

use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DetachedMac0Provider, DetachedSign1Provider, DigestAlgorithm,
    DigestValue, EntropySource, HkdfInput, HkdfSha256Provider, Mac0Request, Mac256Key,
    P256KeyAgreementProvider, P256KeyPair, P256PublicKey, ReallyMeCrypto, SecretBytes,
    Sha2DigestProvider, Sign1Request,
};
use std::cell::Cell;

#[derive(Default)]
pub(super) struct ObservedCrypto {
    pub agreements: Cell<u32>,
    pub macs: Cell<u32>,
}

fn count(calls: &Cell<u32>) -> Result<(), CryptoError> {
    calls.set(
        calls
            .get()
            .checked_add(1)
            .ok_or(CryptoErrorReason::InvalidProviderOutput)?,
    );
    Ok(())
}

impl P256KeyAgreementProvider for ObservedCrypto {
    type PublicKey = P256PublicKey;
    type KeyPair = P256KeyPair;

    fn generate_key_pair(
        &self,
        entropy: &mut dyn EntropySource,
    ) -> Result<Self::KeyPair, CryptoError> {
        ReallyMeCrypto.generate_key_pair(entropy)
    }

    fn parse_public_key(&self, encoded: &[u8]) -> Result<Self::PublicKey, CryptoError> {
        ReallyMeCrypto.parse_public_key(encoded)
    }

    fn derive_shared_secret(
        &self,
        key: &Self::KeyPair,
        peer: &Self::PublicKey,
    ) -> Result<HkdfInput, CryptoError> {
        count(&self.agreements)?;
        ReallyMeCrypto.derive_shared_secret(key, peer)
    }
}

impl Sha2DigestProvider for ObservedCrypto {
    fn digest(&self, algorithm: DigestAlgorithm, input: &[u8]) -> Result<DigestValue, CryptoError> {
        ReallyMeCrypto.digest(algorithm, input)
    }

    fn verify_digest(
        &self,
        algorithm: DigestAlgorithm,
        input: &[u8],
        expected: &DigestValue,
    ) -> Result<(), CryptoError> {
        ReallyMeCrypto.verify_digest(algorithm, input, expected)
    }
}

impl HkdfSha256Provider for ObservedCrypto {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        input: &HkdfInput,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        ReallyMeCrypto.derive_hkdf_sha256(input, salt, info)
    }
}

impl DetachedSign1Provider for ObservedCrypto {
    type Receipt<'a> = <ReallyMeCrypto as DetachedSign1Provider>::Receipt<'a>;

    fn verify_detached_sign1<'a>(
        &'a self,
        request: Sign1Request<'a>,
    ) -> Result<Self::Receipt<'a>, CryptoError> {
        ReallyMeCrypto.verify_detached_sign1(request)
    }
}

impl DetachedMac0Provider for ObservedCrypto {
    type Key = Mac256Key;
    type Receipt<'a> = <ReallyMeCrypto as DetachedMac0Provider>::Receipt<'a>;

    fn verify_detached_mac0<'a>(
        &'a self,
        key: &Self::Key,
        request: Mac0Request<'a>,
    ) -> Result<Self::Receipt<'a>, CryptoError> {
        count(&self.macs)?;
        ReallyMeCrypto.verify_detached_mac0(key, request)
    }
}
