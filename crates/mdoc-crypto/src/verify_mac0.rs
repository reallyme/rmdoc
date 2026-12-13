// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::ZeroizeOnDrop;

use crate::{
    CryptoError, MAX_MAC0_AAD_BYTES, MAX_MAC0_BYTES, MAX_MAC0_PAYLOAD_BYTES, Mac0ErrorReason,
};

/// Exact supported COSE MAC registration; this does not select an ISO profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MacAlgorithm {
    /// RFC 9053 section 3.1: HMAC 256/256, registration 5 and a 32-byte tag.
    Hmac256_256,
}

impl MacAlgorithm {
    /// Return the exact registration, including its tag-length selection.
    #[must_use]
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::Hmac256_256 => 5,
        }
    }
}

/// Local byte caps that can be lowered from the adapter's reviewed maxima.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mac0Limits {
    pub(crate) encoded: usize,
    pub(crate) payload: usize,
    pub(crate) aad: usize,
}

impl Default for Mac0Limits {
    fn default() -> Self {
        Self {
            encoded: MAX_MAC0_BYTES,
            payload: MAX_MAC0_PAYLOAD_BYTES,
            aad: MAX_MAC0_AAD_BYTES,
        }
    }
}

impl Mac0Limits {
    /// Return the configured encoded-message byte cap.
    #[must_use]
    pub const fn encoded_bytes(self) -> usize {
        self.encoded
    }

    /// Return the configured detached-payload byte cap.
    #[must_use]
    pub const fn payload_bytes(self) -> usize {
        self.payload
    }

    /// Return the configured external-AAD byte cap.
    #[must_use]
    pub const fn aad_bytes(self) -> usize {
        self.aad
    }

    /// Set encoded-message, detached-payload, and external-AAD caps respectively.
    ///
    /// Zero is permitted to deny nonempty data in the corresponding field.
    ///
    /// # Errors
    /// Returns `InvalidLimits` if any requested cap exceeds the reviewed maximum.
    pub const fn new(encoded: usize, payload: usize, aad: usize) -> Result<Self, CryptoError> {
        if encoded > MAX_MAC0_BYTES || payload > MAX_MAC0_PAYLOAD_BYTES || aad > MAX_MAC0_AAD_BYTES
        {
            return Err(CryptoError::new(crate::CryptoErrorReason::Mac0(
                Mac0ErrorReason::InvalidLimits,
            )));
        }
        Ok(Self {
            encoded,
            payload,
            aad,
        })
    }
}

/// Explicit borrowed inputs to one detached verification operation.
///
/// No defaults select the algorithm or the AAD. The allowlist must explicitly
/// authorize the exact registration. Input owners retain destruction duties.
pub struct Mac0Request<'a> {
    /// Exact encoded message; this profile accepts optional single tag 17.
    pub encoded: &'a [u8],
    /// Expected payload, transported separately from the null wire slot.
    pub detached_payload: &'a [u8],
    /// Selected received encoding rules; cryptographic algorithm policy remains separate.
    pub profile: mdoc_core::IsoEncodingProfile,
    /// Exact external AAD, including an explicit empty slice when appropriate.
    pub external_aad: &'a [u8],
    /// Exact algorithms authorized by the caller; empty rejects all.
    pub allowed_algorithms: &'a [MacAlgorithm],
    /// Validated local caps for this call.
    pub limits: Mac0Limits,
}

/// Authenticated metadata and the original borrowed verification inputs.
///
/// This primitive evidence establishes a MAC result only. Protocol code must
/// independently bind keys, session transcript, document data, trust and policy.
pub trait Mac0Evidence: ZeroizeOnDrop {
    /// Exact authenticated COSE registration.
    fn algorithm(&self) -> MacAlgorithm;
    /// Original authenticated protected-header bytes, without normalization.
    fn protected_header_bytes(&self) -> &[u8];
    /// Authenticated protected key identifier; unprotected identifiers are excluded.
    fn protected_key_id(&self) -> Option<&[u8]>;
    /// Original encoded message supplied for this successful operation.
    /// Unprotected headers within this message remain unauthenticated.
    fn encoded_message(&self) -> &[u8];
    /// Original detached payload supplied for this successful operation.
    fn detached_payload(&self) -> &[u8];
    /// Original external AAD supplied for this successful operation.
    fn external_aad(&self) -> &[u8];
}

/// Injectable detached Mac0 verification with backend-owned key/evidence types.
///
/// Implementations authenticate exact inputs before returning evidence, enforce
/// limits and allowlists, and protect owned sensitive metadata on every exit.
/// Evidence lifetimes prevent later mutation or destruction of borrowed inputs.
///
/// A receipt cannot escape a local payload owner:
///
/// ```compile_fail,E0515
/// use mdoc_crypto::{CryptoError, DetachedMac0Provider, Mac0Limits, Mac0Request, MacAlgorithm};
/// fn invalid<'a, P: DetachedMac0Provider>(p: &'a P, key: &P::Key, encoded: &'a [u8])
///     -> Result<P::Receipt<'a>, CryptoError>
/// {
///     let payload = [0_u8];
///     p.verify_detached_mac0(key, Mac0Request {
///         profile: mdoc_core::IsoEncodingProfile::Edition2Draft,
///         encoded, detached_payload: &payload, external_aad: &[],
///         allowed_algorithms: &[MacAlgorithm::Hmac256_256], limits: Mac0Limits::default(),
///     })
/// }
/// ```
///
/// Inputs cannot be changed while their evidence is still in use:
///
/// ```compile_fail,E0506
/// use mdoc_crypto::{CryptoError, DetachedMac0Provider, Mac0Evidence, Mac0Limits, Mac0Request, MacAlgorithm};
/// fn invalid<P: DetachedMac0Provider>(p: &P, key: &P::Key, encoded: &[u8])
///     -> Result<(), CryptoError>
/// {
///     let mut payload = [0_u8];
///     let evidence = p.verify_detached_mac0(key, Mac0Request {
///         profile: mdoc_core::IsoEncodingProfile::Edition2Draft,
///         encoded, detached_payload: &payload, external_aad: &[],
///         allowed_algorithms: &[MacAlgorithm::Hmac256_256], limits: Mac0Limits::default(),
///     })?;
///     payload[0] = 1;
///     let _original = evidence.detached_payload();
///     Ok(())
/// }
/// ```
pub trait DetachedMac0Provider {
    /// Protected key owner or opaque platform handle.
    type Key: ZeroizeOnDrop;
    /// Protected evidence bound to the operation's borrowed inputs.
    type Receipt<'a>: Mac0Evidence + 'a
    where
        Self: 'a;

    /// Authenticate detached content with explicit AAD and algorithm policy.
    ///
    /// # Errors
    /// Returns fixed reader-owned encoding, policy, resource or authentication reasons.
    fn verify_detached_mac0<'a>(
        &'a self,
        key: &Self::Key,
        request: Mac0Request<'a>,
    ) -> Result<Self::Receipt<'a>, CryptoError>;
}
