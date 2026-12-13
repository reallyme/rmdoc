// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::derive_device_mac::{derive_mac_key, verify_mac};
use crate::verify_encrypted_document::with_verified_content;
use crate::{
    DeviceMacErrorReason as Reason, EncryptedIssuerVerification, SsiMsoContentBindings,
    VerificationError,
};
use mdoc_core::{
    DeviceAuthenticationKind, EncodedEncryptedDeviceAuthentication, EngagementCipherSuiteHint,
};
use mdoc_crypto::{
    DetachedMac0Provider, HkdfSha256Provider, Mac0Evidence, Mac256Key, OpenedEncryptedDocuments,
    P256KeyAgreementProvider, Sha2DigestProvider,
};
use mdoc_trust::{IssuerTrustError, SsiIssuerTrustContext};
use ssi_trust::TrustConfig;
use zeroize::ZeroizeOnDrop;

/// Device MAC evidence tied to the original HPKE opening and authenticated issuer content.
pub struct SsiEncryptedDeviceMac<'a, E: Mac0Evidence> {
    opened: &'a OpenedEncryptedDocuments<'a>,
    content: &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
    payload: &'a EncodedEncryptedDeviceAuthentication<'a>,
    evidence: E,
}

impl<E: Mac0Evidence> ZeroizeOnDrop for SsiEncryptedDeviceMac<'_, E> {}

impl<'a, E: Mac0Evidence> SsiEncryptedDeviceMac<'a, E> {
    /// Borrow the original protected HPKE opening.
    #[must_use]
    pub const fn opened(&self) -> &'a OpenedEncryptedDocuments<'a> {
        self.opened
    }

    /// Borrow issuer trust, exact-item integrity and device namespace authorization.
    #[must_use]
    pub const fn content(&self) -> &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext> {
        self.content
    }

    /// Borrow the exact alternate-transcript authentication payload.
    #[must_use]
    pub const fn payload(&self) -> &'a EncodedEncryptedDeviceAuthentication<'a> {
        self.payload
    }

    /// Borrow the shared detached-MAC receipt.
    #[must_use]
    pub const fn mac(&self) -> &E {
        &self.evidence
    }
}

/// Verify an HPKE-opened credential with the P-256 device MAC mechanism.
/// The reader retains the active proximity session key pair for this operation.
/// Issuer trust and original item integrity are checked before private-key use.
/// # Errors
/// Returns fixed wire, issuer, agreement, MAC, or provider-contract failures.
pub fn with_verified_encrypted_device_mac<P, R>(
    opened: &OpenedEncryptedDocuments<'_>,
    document_index: usize,
    provider: &P,
    reader_key: &P::KeyPair,
    issuer: EncryptedIssuerVerification<'_>,
    configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    consume: impl for<'a> FnOnce(SsiEncryptedDeviceMac<'a, P::Receipt<'a>>) -> R,
) -> Result<R, VerificationError>
where
    P: P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    with_verified_content(
        opened,
        document_index,
        provider,
        issuer,
        configure_trust,
        |content, payload| {
            verify_payload(provider, reader_key, opened, content, payload).map(consume)
        },
    )
}

pub(crate) fn verify_payload<'a, P>(
    provider: &'a P,
    reader_key: &'a P::KeyPair,
    opened: &'a OpenedEncryptedDocuments<'a>,
    content: &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
    payload: &'a EncodedEncryptedDeviceAuthentication<'a>,
) -> Result<SsiEncryptedDeviceMac<'a, P::Receipt<'a>>, VerificationError>
where
    P: P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    if !opened.contains_document(payload.document())? {
        return Err(crate::AuthenticatedCoverageErrorReason::ContextMismatch.into());
    }
    let authentication = payload.document().device_signed().authentication();
    if authentication.kind() != DeviceAuthenticationKind::Mac {
        return Err(Reason::WrongMechanism.into());
    }
    let input =
        crate::validate_device_mac_profile::validate_device_mac_profile(payload.document())?;
    let binding = payload.binding();
    let session = binding.session().ok_or(Reason::AgreementKeyRejected)?;
    let security = session.context().engagement().security();
    if security.cipher_suite_hint() != EngagementCipherSuiteHint::Suite1 {
        return Err(Reason::AgreementKeyRejected.into());
    }
    let tagged = binding.device_mac_transcript_bytes()?;
    let key = derive_mac_key(
        provider,
        reader_key,
        content,
        security.unverified_device_key_cbor(),
        session.reader_key().unverified_key_cbor(),
        tagged.as_bytes(),
    )?;
    let evidence = verify_mac(provider, &key, input, payload.as_encoded())?;
    Ok(SsiEncryptedDeviceMac {
        opened,
        content,
        payload,
        evidence,
    })
}

impl<E: Mac0Evidence> core::fmt::Debug for SsiEncryptedDeviceMac<'_, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiEncryptedDeviceMac(REDACTED)")
    }
}
