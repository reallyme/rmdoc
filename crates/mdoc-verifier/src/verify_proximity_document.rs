// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::derive_device_mac::{derive_mac_key, verify_mac};
use crate::verify_encrypted_document::with_trusted_content;
use crate::{
    DeviceMacErrorReason, IssuerVerification, SsiMsoContentBindings, VerificationError,
    verify_ssi_device_signature,
};
use mdoc_core::{
    DeviceAuthenticationKind, EncodedDeviceAuthentication, EncodedProximityTranscript,
    EngagementCipherSuiteHint, MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES, ResponseDocument,
    encode_proximity_device_authentication,
};
use mdoc_crypto::{
    DetachedMac0Provider, DetachedSign1Provider, HkdfSha256Provider, Mac256Key,
    P256KeyAgreementProvider, Sha2DigestProvider, Sign1Limits, Sign1Suite,
};
use mdoc_trust::{IssuerTrustError, SsiIssuerTrustContext};
use ssi_trust::TrustConfig;

/// Issuer and device requirements applied to a plain proximity document.
pub struct ProximityDocumentVerification<'a> {
    /// Issuer path, presentation time and certificate status providers.
    pub issuer: IssuerVerification<'a>,
    /// Allowed detached device signature suites.
    pub device_suites: &'a [Sign1Suite],
    /// Local COSE signature input limits.
    pub device_limits: Sign1Limits,
}

/// Authenticate the issuer, exact signed fields and device proof using the
/// supplied proximity transcript. The caller must obtain the transcript and
/// response from the same actual exchange and bind disclosures to its request.
/// # Errors
/// Returns fixed issuer, wire, digest, key grant, signature or device MAC errors.
pub fn with_verified_proximity_document<P, R>(
    document: &ResponseDocument<'_>,
    transcript: &EncodedProximityTranscript<'_>,
    provider: &P,
    policy: ProximityDocumentVerification<'_>,
    reader_key: Option<&P::KeyPair>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    consume: impl for<'a> FnOnce(
        &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
        DeviceAuthenticationKind,
    ) -> R,
) -> Result<R, VerificationError>
where
    P: P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    let transcript_view = transcript.view()?;
    let payload = encode_proximity_device_authentication::<MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES>(
        document,
        transcript_view.transcript(),
    )?;
    with_trusted_content(
        document,
        provider,
        policy.issuer,
        configure_trust,
        |content| {
            let authentication = document.device_signed().authentication();
            let mechanism = authentication.kind();
            match mechanism {
                DeviceAuthenticationKind::Signature => {
                    verify_ssi_device_signature(
                        provider,
                        content,
                        &payload,
                        policy.device_suites,
                        policy.device_limits,
                    )?;
                }
                DeviceAuthenticationKind::Mac => {
                    verify_device_mac(provider, reader_key, content, transcript, &payload)?;
                }
            }
            Ok(consume(content, mechanism))
        },
    )
}

pub(crate) fn verify_device_mac<P>(
    provider: &P,
    reader_key: Option<&P::KeyPair>,
    content: &SsiMsoContentBindings<'_, SsiIssuerTrustContext>,
    transcript: &EncodedProximityTranscript<'_>,
    payload: &EncodedDeviceAuthentication<'_>,
) -> Result<(), VerificationError>
where
    P: P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    let reader_key = reader_key.ok_or(DeviceMacErrorReason::ReaderKeyMissing)?;
    let input =
        crate::validate_device_mac_profile::validate_device_mac_profile(payload.document())?;
    let security = transcript.context().engagement().security();
    if security.cipher_suite_hint() != EngagementCipherSuiteHint::Suite1 {
        return Err(DeviceMacErrorReason::AgreementKeyRejected.into());
    }
    let key = derive_mac_key(
        provider,
        reader_key,
        content,
        security.unverified_device_key_cbor(),
        transcript.reader_key().unverified_key_cbor(),
        transcript.as_encoded(),
    )?;
    verify_mac(provider, &key, input, payload.as_encoded())?;
    Ok(())
}
