// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DeviceSignatureErrorReason as Reason, SsiMsoContentBindings, VerificationError};
use mdoc_core::{DeviceAuthenticationKind, EncodedDeviceAuthentication, ResponseDocument};
use mdoc_crypto::{
    DetachedSign1Provider, DetachedSign1Purpose, Sign1Evidence, Sign1Limits, Sign1Request,
    Sign1Suite,
};
use zeroize::ZeroizeOnDrop;

/// Device signature under the actual issuer-authenticated MSO key and exact payload.
/// Retains issuer-item integrity, device-element authorization and original payload
/// owners. It does not establish session freshness, key storage, holder liveness,
/// credential administrative status, request completeness or final acceptance.
///
/// No receipt can escape its protected authentication-payload owner:
/// ```compile_fail
/// use mdoc_core::{
///     EncodedDeviceAuthentication, ResponseDocument, UnverifiedProximityTranscript,
///     encode_proximity_device_authentication,
/// };
/// use mdoc_crypto::{DetachedSign1Provider, Sign1Limits, Sign1Suite};
/// use mdoc_verifier::{
///     SsiDeviceSignature, SsiMsoContentBindings, VerificationError, verify_ssi_device_signature,
/// };
/// use zeroize::Zeroizing;
/// fn invalid<'a, P: DetachedSign1Provider>(
///     p: &'a P,
///     content: &'a SsiMsoContentBindings<'a, Zeroizing<Vec<u8>>>,
///     document: &'a ResponseDocument<'a>,
///     transcript: &'a UnverifiedProximityTranscript<'a>,
/// ) -> Result<SsiDeviceSignature<'a, Zeroizing<Vec<u8>>, P::Receipt<'a>>, VerificationError> {
///     let payload = encode_proximity_device_authentication::<4096>(document, transcript)?;
///     verify_ssi_device_signature(
///         p,
///         content,
///         &payload,
///         &[Sign1Suite::Es256P256],
///         Sign1Limits::default(),
///     )
/// }
/// ```
/// The signature receipt cannot outlive the actual content-binding owner:
/// ```compile_fail
/// use mdoc_core::EncodedDeviceAuthentication;
/// use mdoc_crypto::{DetachedSign1Provider, Sign1Limits, Sign1Suite};
/// use mdoc_verifier::{
///     SsiDeviceSignature, SsiMsoContentBindings, VerificationError, verify_ssi_device_signature,
/// };
/// use zeroize::Zeroizing;
/// fn invalid<'a, P: DetachedSign1Provider>(
///     p: &'a P,
///     content: SsiMsoContentBindings<'a, Zeroizing<Vec<u8>>>,
///     payload: &'a EncodedDeviceAuthentication<'a>,
/// ) -> Result<SsiDeviceSignature<'a, Zeroizing<Vec<u8>>, P::Receipt<'a>>, VerificationError> {
///     verify_ssi_device_signature(
///         p,
///         &content,
///         payload,
///         &[Sign1Suite::Es256P256],
///         Sign1Limits::default(),
///     )
/// }
/// ```
pub struct SsiDeviceSignature<'a, T: ZeroizeOnDrop, E: Sign1Evidence> {
    content: &'a SsiMsoContentBindings<'a, T>,
    payload: &'a EncodedDeviceAuthentication<'a>,
    evidence: E,
}
impl<T: ZeroizeOnDrop, E: Sign1Evidence> ZeroizeOnDrop for SsiDeviceSignature<'_, T, E> {}

/// Verify 2021 9.1.3.4/.6 / DIS 12.4.4 exact DeviceAuthenticationBytes.
/// Select the key and signature only from the actual authenticated MSO/response.
/// Previously verified issuer digests and device-key grants cannot be substituted.
/// The caller selects the intended session transcript when preparing `payload`;
/// this operation verifies its signature, without inventing a freshness assertion.
/// # Errors
/// Returns fixed context, mechanism, crypto or provider-contract reasons.
pub fn verify_ssi_device_signature<'a, T: ZeroizeOnDrop, P: DetachedSign1Provider>(
    provider: &'a P,
    content: &'a SsiMsoContentBindings<'a, T>,
    payload: &'a EncodedDeviceAuthentication<'a>,
    allowed_suites: &'a [Sign1Suite],
    limits: Sign1Limits,
) -> Result<SsiDeviceSignature<'a, T, P::Receipt<'a>>, VerificationError> {
    let evidence = verify(
        provider,
        content,
        payload.document(),
        payload.as_encoded(),
        allowed_suites,
        limits,
    )?;
    Ok(SsiDeviceSignature {
        content,
        payload,
        evidence,
    })
}

pub(crate) fn verify<'a, T: ZeroizeOnDrop, P: DetachedSign1Provider>(
    provider: &'a P,
    content: &'a SsiMsoContentBindings<'a, T>,
    expected_document: &'a ResponseDocument<'a>,
    detached: &'a [u8],
    allowed_suites: &'a [Sign1Suite],
    limits: Sign1Limits,
) -> Result<P::Receipt<'a>, VerificationError> {
    let mso = content.authenticated_mso();
    let document = mso.owner().issuer().input().document();
    if !core::ptr::eq(expected_document, document) {
        return Err(Reason::ContextMismatch.into());
    }
    let auth = document.device_signed().authentication();
    if auth.kind() != DeviceAuthenticationKind::Signature {
        return Err(Reason::WrongMechanism.into());
    }
    let key = mso.mso().device_key_info().unverified_device_key_cbor();
    let encoded = auth.unverified_cose_array();
    let profile = document.response().encoding_profile();
    let evidence = provider
        .verify_detached_sign1(Sign1Request {
            encoded,
            key_cbor: key,
            detached_payload: detached,
            profile,
            purpose: DetachedSign1Purpose::DeviceAuthentication,
            allowed_suites,
            limits,
        })
        .map_err(Reason::Crypto)?;
    if evidence.encoded_message() != encoded
        || evidence.original_key_cbor() != key
        || evidence.detached_payload() != detached
        || evidence.profile() != profile
        || evidence.purpose() != DetachedSign1Purpose::DeviceAuthentication
        || !allowed_suites.contains(&evidence.suite())
    {
        return Err(Reason::ProviderContract.into());
    }
    Ok(evidence)
}
impl<'a, T: ZeroizeOnDrop, E: Sign1Evidence> SsiDeviceSignature<'a, T, E> {
    /// Borrow the original actual-source integrity and authorization receipt.
    #[must_use]
    pub const fn content(&self) -> &'a SsiMsoContentBindings<'a, T> {
        self.content
    }
    /// Borrow the actual exact authentication payload and intended transcript.
    #[must_use]
    pub const fn payload(&self) -> &'a EncodedDeviceAuthentication<'a> {
        self.payload
    }
    /// Borrow protected primitive evidence; it does not add a trust assertion.
    #[must_use]
    pub const fn signature(&self) -> &E {
        &self.evidence
    }
}
impl<T: ZeroizeOnDrop, E: Sign1Evidence> core::fmt::Debug for SsiDeviceSignature<'_, T, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiDeviceSignature(REDACTED)")
    }
}
