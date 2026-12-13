// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ProximityError, ProximityErrorReason};
use mdoc_core::{EncodedProximityTranscript, EngagementCipherSuiteHint};
use mdoc_crypto::{
    AES256_KEY_BYTES, Aes256Key, DigestAlgorithm, HkdfInput, HkdfSha256Provider,
    SHA256_DIGEST_BYTES, Sha2DigestProvider,
};
use secrecy::ExposeSecret;
use zeroize::ZeroizeOnDrop;
const READER_INFO: &[u8] = b"SKReader";
const DEVICE_INFO: &[u8] = b"SKDevice";
// Representation bounds for the ECDH curves listed for suite 1. Length does not
// validate a curve, point, key binding, freshness or XDH non-contributory output.
const AGREEMENT_OUTPUT_SIZES: &[usize] = &[32, 40, 48, 56, 64, 66];
pub(crate) struct CipherKeys {
    pub(crate) reader: Aes256Key,
    pub(crate) device: Aes256Key,
}
impl ZeroizeOnDrop for CipherKeys {}
pub(crate) fn derive_keys(
    input: HkdfInput,
    transcript: &EncodedProximityTranscript<'_>,
    digest: &impl Sha2DigestProvider,
    hkdf: &impl HkdfSha256Provider,
) -> Result<CipherKeys, ProximityError> {
    if transcript
        .context()
        .engagement()
        .security()
        .cipher_suite_hint()
        != EngagementCipherSuiteHint::Suite1
    {
        return Err(ProximityErrorReason::UnsupportedCipherSuite.into());
    }
    if !AGREEMENT_OUTPUT_SIZES.contains(&input.expose_secret().len()) {
        return Err(ProximityErrorReason::InvalidAgreementLength.into());
    }
    // 2021 9.1.1.5 / DIS 12.2.5 hash the complete wrapped transcript,
    // then use the exact direction label as HKDF info. Never hash the raw array
    // instead, append terminators, invent a prefix or use a generic domain KDF.
    let salt = digest.digest(DigestAlgorithm::Sha256, transcript.as_encoded())?;
    if salt.algorithm() != DigestAlgorithm::Sha256 || salt.as_bytes().len() != SHA256_DIGEST_BYTES {
        return Err(ProximityErrorReason::InvalidProviderOutput.into());
    }
    let reader = Aes256Key::from_derived(hkdf.derive_hkdf_sha256::<AES256_KEY_BYTES>(
        &input,
        Some(salt.as_bytes()),
        READER_INFO,
    )?);
    let device = Aes256Key::from_derived(hkdf.derive_hkdf_sha256::<AES256_KEY_BYTES>(
        &input,
        Some(salt.as_bytes()),
        DEVICE_INFO,
    )?);
    Ok(CipherKeys { reader, device })
}
