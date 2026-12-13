// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_encrypted_document::with_trusted_content;
use crate::verify_ssi_device_signature::verify;
use crate::{DeviceSignatureVerification, SsiMsoContentBindings, VerificationError};
use mdoc_core::{
    ExpectedRemoteTranscript, MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES, ResponseDocument,
    encode_remote_device_authentication,
};
use mdoc_crypto::{DetachedSign1Provider, Sha2DigestProvider};
use mdoc_trust::{IssuerTrustError, SsiIssuerTrustContext};
use ssi_trust::TrustConfig;

/// Verify issuer and device signatures over an exact remote presentation.
/// Supply the expected transcript from the live host transaction before examining
/// the holder response. The host selects the requested document and requirements,
/// ensures a single-use presentation context, and owns the protocol and disclosure
/// policy. This operation supports the detached signature mechanism.
/// # Errors
/// Returns fixed issuer, wire, digest, authorization or signature failures.
pub fn with_verified_remote_document<P, R>(
    document: &ResponseDocument<'_>,
    expected: &ExpectedRemoteTranscript<'_>,
    provider: &P,
    policy: DeviceSignatureVerification<'_>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    consume: impl for<'a> FnOnce(&'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>) -> R,
) -> Result<R, VerificationError>
where
    P: DetachedSign1Provider + Sha2DigestProvider,
{
    let payload = encode_remote_device_authentication::<MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES>(
        document, expected,
    )?;
    with_trusted_content(
        document,
        provider,
        policy.issuer,
        configure_trust,
        |content| {
            verify(
                provider,
                content,
                document,
                payload.as_bytes(),
                policy.device_suites,
                policy.device_limits,
            )?;
            Ok(consume(content))
        },
    )
}
