// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use cose::{
    CoseMac0Error, CoseMac0ErrorReason, CoseMac0Limits, CoseMac0VerifyRequest, CoseMacAlgorithm,
    CoseMacKey, VerifiedDetachedCoseMac0, cose_verify_mac0_detached,
};
use mdoc_core::{ErrorReason, SensitiveBytes};
use secrecy::ExposeSecret;
use zeroize::ZeroizeOnDrop;

use crate::{
    CryptoError, CryptoErrorReason, DetachedMac0Provider, MAC256_KEY_BYTES, Mac0ErrorReason,
    Mac0Evidence, Mac0Request, MacAlgorithm, ReallyMeCrypto, SecretBytes,
};

/// Non-exporting direct HMAC 256/256 key in the reviewed COSE secrecy owner.
pub struct Mac256Key {
    key: CoseMacKey,
}

impl Mac256Key {
    /// Import an exact 32-byte direct key through protected temporary ownership.
    ///
    /// # Errors
    /// Returns invalid secret length, allocation failure, or a fixed provider reason.
    pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {
        if input.len() != MAC256_KEY_BYTES {
            return Err(CryptoErrorReason::InvalidSecretLength.into());
        }
        let bytes =
            SensitiveBytes::<MAC256_KEY_BYTES>::copy_from_slice(input).map_err(|error| {
                if error.reason() == ErrorReason::AllocationFailed {
                    CryptoError::new(CryptoErrorReason::AllocationFailed)
                } else {
                    Mac0ErrorReason::BackendFailure.into()
                }
            })?;
        let key = CoseMacKey::new(CoseMacAlgorithm::Hmac256_256, bytes.into_zeroizing())
            .map_err(map_error)?;
        Ok(Self { key })
    }

    /// Consume derived bytes into the MAC role; all protected import copies clear.
    ///
    /// This does not construct or validate a protocol-specific KDF context.
    ///
    /// # Errors
    /// Returns allocation failure or a fixed provider-import failure reason.
    pub fn from_derived(material: SecretBytes<MAC256_KEY_BYTES>) -> Result<Self, CryptoError> {
        Self::from_slice(material.expose_secret())
    }
}

// The sole field owns a secrecy-wrapped key and wipes on drop; this wrapper
// offers no export, formatting or cloning route around that owner.
impl ZeroizeOnDrop for Mac256Key {}

/// Protected authenticated metadata bound to exact original borrowed inputs.
pub struct VerifiedMac0<'a> {
    authenticated: VerifiedDetachedCoseMac0,
    input: Mac0Request<'a>,
}

// The dependency receipt wipes owned metadata. Input slices are borrowed and
// remain under the original owners' destruction model throughout this lifetime.
impl ZeroizeOnDrop for VerifiedMac0<'_> {}

impl Mac0Evidence for VerifiedMac0<'_> {
    fn algorithm(&self) -> MacAlgorithm {
        MacAlgorithm::Hmac256_256
    }
    fn protected_header_bytes(&self) -> &[u8] {
        self.authenticated.protected_header_bytes()
    }
    fn protected_key_id(&self) -> Option<&[u8]> {
        self.authenticated.protected_key_id()
    }
    fn encoded_message(&self) -> &[u8] {
        self.input.encoded
    }
    fn detached_payload(&self) -> &[u8] {
        self.input.detached_payload
    }
    fn external_aad(&self) -> &[u8] {
        self.input.external_aad
    }
}

impl DetachedMac0Provider for ReallyMeCrypto {
    type Key = Mac256Key;
    type Receipt<'a> = VerifiedMac0<'a>;

    fn verify_detached_mac0<'a>(
        &'a self,
        key: &Self::Key,
        request: Mac0Request<'a>,
    ) -> Result<Self::Receipt<'a>, CryptoError> {
        if !request
            .allowed_algorithms
            .contains(&MacAlgorithm::Hmac256_256)
        {
            return Err(Mac0ErrorReason::UnsupportedAlgorithm.into());
        }
        // RFC 9052 section 6.3 authenticates the received protected bstr with
        // explicit AAD and payload. Delegate the complete COSE operation; never
        // rebuild protected headers or substitute an attached-content operation.
        let authenticated = cose_verify_mac0_detached(
            CoseMac0VerifyRequest {
                encoded: request.encoded,
                detached_payload: request.detached_payload,
                external_aad: request.external_aad,
                profile: match request.profile {
                    mdoc_core::IsoEncodingProfile::Iso2021 => {
                        cose::containers::ContainerProfile::Iso2021
                    }
                    mdoc_core::IsoEncodingProfile::Edition2Draft => {
                        cose::containers::ContainerProfile::IsoEdition2Dis
                    }
                },
                allowed_algorithms: &[CoseMacAlgorithm::Hmac256_256],
                limits: CoseMac0Limits {
                    encoded_bytes: request.limits.encoded,
                    payload_bytes: request.limits.payload,
                    external_aad_bytes: request.limits.aad,
                },
            },
            &key.key,
        )
        .map_err(map_error)?;
        if authenticated.algorithm() != CoseMacAlgorithm::Hmac256_256 {
            return Err(CryptoErrorReason::InvalidProviderOutput.into());
        }
        Ok(VerifiedMac0 {
            authenticated,
            input: request,
        })
    }
}

fn map_error(error: CoseMac0Error) -> CryptoError {
    let reason = match error.reason() {
        CoseMac0ErrorReason::MalformedCbor => Mac0ErrorReason::MalformedCbor,
        CoseMac0ErrorReason::NonCanonicalCbor => Mac0ErrorReason::NonPreferredEncoding,
        CoseMac0ErrorReason::UnexpectedTag => Mac0ErrorReason::UnexpectedTag,
        CoseMac0ErrorReason::InvalidStructure => Mac0ErrorReason::InvalidStructure,
        CoseMac0ErrorReason::DuplicateHeader => Mac0ErrorReason::DuplicateHeader,
        CoseMac0ErrorReason::MissingProtectedAlgorithm => {
            Mac0ErrorReason::MissingProtectedAlgorithm
        }
        CoseMac0ErrorReason::UnsupportedAlgorithm => Mac0ErrorReason::UnsupportedAlgorithm,
        CoseMac0ErrorReason::UnprotectedSecurityHeader => {
            Mac0ErrorReason::UnprotectedSecurityHeader
        }
        CoseMac0ErrorReason::UnsupportedCriticalHeader => {
            Mac0ErrorReason::UnsupportedCriticalHeader
        }
        CoseMac0ErrorReason::DetachedPayloadRequired => Mac0ErrorReason::DetachedPayloadRequired,
        CoseMac0ErrorReason::InvalidTagLength => Mac0ErrorReason::InvalidTagLength,
        CoseMac0ErrorReason::InvalidKeyLength => Mac0ErrorReason::InvalidKeyLength,
        CoseMac0ErrorReason::KeyAlgorithmMismatch => Mac0ErrorReason::KeyAlgorithmMismatch,
        CoseMac0ErrorReason::AuthenticationFailed => Mac0ErrorReason::AuthenticationFailed,
        CoseMac0ErrorReason::ResourceLimitExceeded => Mac0ErrorReason::ResourceLimitExceeded,
        CoseMac0ErrorReason::ProviderUnavailable => Mac0ErrorReason::ProviderUnavailable,
        CoseMac0ErrorReason::BackendFailure => Mac0ErrorReason::BackendFailure,
        _ => Mac0ErrorReason::BackendFailure,
    };
    reason.into()
}
