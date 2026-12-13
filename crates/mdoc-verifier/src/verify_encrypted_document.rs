// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    SsiEncryptedDeviceSignature, SsiMsoContentBindings, VerificationError,
    authenticate_ssi_issuer_with_trust, bind_ssi_authenticated_mso, prepare_ssi_issuer_input,
    verify_ssi_encrypted_device_signature, verify_ssi_mso_content_bindings,
};
use mdoc_core::{
    EncodedEncryptedDeviceAuthentication, ErrorReason, MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
    ReaderError, ResponseDocument, encode_encrypted_device_authentication,
};
use mdoc_crypto::{
    DetachedSign1Provider, OpenedEncryptedDocuments, Sha2DigestProvider, Sign1Limits, Sign1Suite,
};
use mdoc_trust::{IssuerCertificateScope, IssuerTrustError, SsiIssuerTrustContext};
use ssi_revocation::StatusChecker;
use ssi_trust::{SignatureVerifier, TrustConfig};

/// Caller-selected trust and validation time for an mdoc issuer.
pub struct IssuerVerification<'a> {
    /// Current verification time in Unix seconds.
    pub now: u64,
    /// Certificate profile selected by the reader.
    pub scope: IssuerCertificateScope,
    /// Provider for certificate signatures.
    pub certificate_signatures: &'a dyn SignatureVerifier,
    /// Provider for certificate status under the configured deployment policy.
    pub certificate_status: &'a dyn StatusChecker,
}

/// Issuer inputs for the opened credential entry points.
pub type EncryptedIssuerVerification<'a> = IssuerVerification<'a>;

/// Issuer trust and detached device-signature policy.
pub struct DeviceSignatureVerification<'a> {
    /// Explicit issuer trust, status and time requirements.
    pub issuer: EncryptedIssuerVerification<'a>,
    /// Nonempty allowlist of supported ISO device-signature suites.
    pub device_suites: &'a [Sign1Suite],
    /// Local COSE verification limits.
    pub device_limits: Sign1Limits,
}

/// Device-signature policy for the opened-document operation.
pub type EncryptedDocumentVerification<'a> = DeviceSignatureVerification<'a>;

/// Verify an opened document from issuer certificate trust through device
/// signature. Pass the resulting protected evidence to the consumer while the
/// original inputs are in scope. Application coverage and acceptance are separate.
/// # Errors
/// Returns fixed errors from the wire, trust, content or signature checks.
pub fn with_verified_encrypted_document<P, R>(
    opened: &OpenedEncryptedDocuments<'_>,
    document_index: usize,
    provider: &P,
    policy: EncryptedDocumentVerification<'_>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    consume: impl for<'a> FnOnce(
        SsiEncryptedDeviceSignature<'a, SsiIssuerTrustContext, P::Receipt<'a>>,
    ) -> R,
) -> Result<R, VerificationError>
where
    P: DetachedSign1Provider + Sha2DigestProvider,
{
    with_verified_content(
        opened,
        document_index,
        provider,
        policy.issuer,
        configure_trust,
        |content, payload| {
            let signature = verify_ssi_encrypted_device_signature(
                provider,
                opened,
                content,
                payload,
                policy.device_suites,
                policy.device_limits,
            )?;
            Ok(consume(signature))
        },
    )
}

pub(crate) fn with_verified_content<R>(
    opened: &OpenedEncryptedDocuments<'_>,
    document_index: usize,
    digest: &impl Sha2DigestProvider,
    policy: EncryptedIssuerVerification<'_>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    consume: impl for<'a> FnOnce(
        &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
        &'a EncodedEncryptedDeviceAuthentication<'a>,
    ) -> Result<R, VerificationError>,
) -> Result<R, VerificationError> {
    let document = opened
        .document_at(document_index)?
        .ok_or_else(|| ReaderError::new(ErrorReason::InvalidByteRange))?;
    with_trusted_content(&document, digest, policy, configure_trust, |content| {
        let payload = encode_encrypted_device_authentication::<
            MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
        >(&document)?;
        consume(content, &payload)
    })
}

pub(crate) fn with_trusted_content<R>(
    document: &ResponseDocument<'_>,
    digest: &impl Sha2DigestProvider,
    policy: IssuerVerification<'_>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    consume: impl for<'a> FnOnce(
        &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
    ) -> Result<R, VerificationError>,
) -> Result<R, VerificationError> {
    let input = prepare_ssi_issuer_input(document)?;
    let issuer = authenticate_ssi_issuer_with_trust(
        &input,
        policy.now,
        policy.scope,
        configure_trust,
        policy.certificate_signatures,
        policy.certificate_status,
    )?;
    let mso = bind_ssi_authenticated_mso(&issuer)?;
    let view = mso.view()?;
    let content = verify_ssi_mso_content_bindings(digest, &view)?;
    if policy.scope == mdoc_trust::IssuerCertificateScope::MobileDrivingLicence {
        // An issuer signature is not a certificate-profile assessment. Keep the
        // explicit mDL field gate inside every high-level verified workflow.
        mdoc_trust::verify_mdl_issuer_certificate_profile(
            issuer.context(),
            document.response().encoding_profile(),
        )?;
    }
    consume(&content)
}
