// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_crypto::{
    CryptoErrorReason, DetachedMac0Provider, Mac0ErrorReason, Mac0Evidence, Mac0Limits,
    Mac0Request, Mac256Key, MacAlgorithm, ReallyMeCrypto,
};

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

/// Exercise arbitrary detached messages with fixed synthetic verification context.
///
/// # Errors
/// Returns a fixed invariant reason for unexpected provider failures or changed evidence.
pub fn exercise_mac0(encoded: &[u8]) -> Result<(), InvariantError> {
    if encoded.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let key = Mac256Key::from_slice(&[0x42; 32]).map_err(|_| InvariantReason::ProviderFailure)?;
    let payload = b"synthetic detached payload";
    let request = Mac0Request {
        profile: mdoc_core::IsoEncodingProfile::Edition2Draft,
        encoded,
        detached_payload: payload,
        external_aad: &[],
        allowed_algorithms: &[MacAlgorithm::Hmac256_256],
        limits: Mac0Limits::default(),
    };
    match ReallyMeCrypto.verify_detached_mac0(&key, request) {
        Ok(evidence) => {
            if evidence.encoded_message() != encoded
                || evidence.detached_payload() != payload
                || !evidence.external_aad().is_empty()
                || evidence.algorithm() != MacAlgorithm::Hmac256_256
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
        Err(error) => match error.reason() {
            CryptoErrorReason::Mac0(
                Mac0ErrorReason::MalformedCbor
                | Mac0ErrorReason::NonPreferredEncoding
                | Mac0ErrorReason::UnexpectedTag
                | Mac0ErrorReason::InvalidStructure
                | Mac0ErrorReason::DuplicateHeader
                | Mac0ErrorReason::MissingProtectedAlgorithm
                | Mac0ErrorReason::UnsupportedAlgorithm
                | Mac0ErrorReason::UnprotectedSecurityHeader
                | Mac0ErrorReason::UnsupportedCriticalHeader
                | Mac0ErrorReason::DetachedPayloadRequired
                | Mac0ErrorReason::InvalidTagLength
                | Mac0ErrorReason::AuthenticationFailed
                | Mac0ErrorReason::ResourceLimitExceeded,
            ) => {}
            _ => return Err(InvariantReason::ProviderFailure.into()),
        },
    }
    Ok(())
}
