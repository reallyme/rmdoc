// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{CryptoError, Sign1ErrorReason};
use mdoc_core::IsoEncodingProfile;
use zeroize::ZeroizeOnDrop;
/// Local complete signature-envelope work cap, not an ISO maximum.
pub const MAX_SIGN1_BYTES: usize = 65_536;
/// Local authentication-payload work cap, not an ISO maximum.
pub const MAX_SIGN1_PAYLOAD_BYTES: usize = 1_048_576;
/// Local original public COSE_Key work cap, not a curve-coordinate size.
pub const MAX_SIGN1_KEY_BYTES: usize = 4096;
/// Exact implemented signature registration and named curve, never inferred from length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Sign1Suite {
    /// ES256 (-7) with P-256.
    Es256P256,
    /// ES384 (-35) with P-384.
    Es384P384,
    /// ES512 (-36) with P-521.
    Es512P521,
    /// EdDSA (-8) with Ed25519.
    EdDsaEd25519,
}
/// Caller-selected ISO content purpose; key roles remain outside shared key APIs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetachedSign1Purpose {
    /// ISO device authentication over exact DeviceAuthenticationBytes.
    DeviceAuthentication,
    /// ISO authentication of one original reader request.
    ReaderAuthentication,
    /// Edition-2 draft authentication of the original whole reader request.
    ReaderAuthenticationAll,
}
/// Explicit local byte budgets. Zero denies nonempty material in that field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sign1Limits {
    pub(crate) encoded: usize,
    pub(crate) payload: usize,
    pub(crate) key: usize,
}
impl Default for Sign1Limits {
    fn default() -> Self {
        Self {
            encoded: MAX_SIGN1_BYTES,
            payload: MAX_SIGN1_PAYLOAD_BYTES,
            key: MAX_SIGN1_KEY_BYTES,
        }
    }
}
impl Sign1Limits {
    /// Select reviewed or lower local caps, without raising shared provider ceilings.
    /// # Errors
    /// Return a fixed invalid-limits reason for any larger cap.
    pub const fn new(encoded: usize, payload: usize, key: usize) -> Result<Self, CryptoError> {
        if encoded > MAX_SIGN1_BYTES
            || payload > MAX_SIGN1_PAYLOAD_BYTES
            || key > MAX_SIGN1_KEY_BYTES
        {
            return Err(CryptoError::new(crate::CryptoErrorReason::Sign1(
                Sign1ErrorReason::InvalidLimits,
            )));
        }
        Ok(Self {
            encoded,
            payload,
            key,
        })
    }
}
/// Exact borrowed inputs; ISO AAD is always empty and the payload must be detached.
/// Original owners retain destruction duties. Empty suite lists deny verification.
pub struct Sign1Request<'a> {
    /// Complete untagged COSE_Sign1 from the selected authentication field.
    pub encoded: &'a [u8],
    /// Original public COSE_Key, supplied only after the protocol selects its source.
    pub key_cbor: &'a [u8],
    /// Complete exact authentication bytes, including their required wrapper.
    pub detached_payload: &'a [u8],
    /// Explicit received ISO encoding target.
    pub profile: IsoEncodingProfile,
    /// Explicit detached authentication purpose.
    pub purpose: DetachedSign1Purpose,
    /// Exact approved algorithm/curve pairs, never an inferred fallback list.
    pub allowed_suites: &'a [Sign1Suite],
    /// Explicit reviewed or lower per-call work caps.
    pub limits: Sign1Limits,
}
/// Primitive evidence retains actual inputs; it is not device, trust or session proof.
pub trait Sign1Evidence: ZeroizeOnDrop {
    /// Exact authenticated algorithm/curve pair.
    fn suite(&self) -> Sign1Suite;
    /// Original encoded envelope input.
    fn encoded_message(&self) -> &[u8];
    /// Original public-key input, before shared point normalization.
    fn original_key_cbor(&self) -> &[u8];
    /// Original detached payload input.
    fn detached_payload(&self) -> &[u8];
    /// Actual authenticated protected-header bytes.
    fn protected_header_bytes(&self) -> &[u8];
    /// Selected ISO encoding profile.
    fn profile(&self) -> IsoEncodingProfile;
    /// Selected detached authentication purpose.
    fn purpose(&self) -> DetachedSign1Purpose;
}
/// Explicit trusted crypto-provider boundary, shared by native and WASM consumers.
pub trait DetachedSign1Provider {
    /// Protected evidence cannot outlive the actual request inputs/provider.
    type Receipt<'a>: Sign1Evidence
    where
        Self: 'a;
    /// Verify the complete Sig_structure under an explicitly authorized public key.
    /// # Errors
    /// Return only fixed typed policy, key, format, resource or authentication failures.
    fn verify_detached_sign1<'a>(
        &'a self,
        request: Sign1Request<'a>,
    ) -> Result<Self::Receipt<'a>, CryptoError>;
}
