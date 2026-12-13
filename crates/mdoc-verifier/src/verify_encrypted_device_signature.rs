// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DeviceSignatureErrorReason as Reason, SsiMsoContentBindings, VerificationError};
use mdoc_core::EncodedEncryptedDeviceAuthentication;
use mdoc_crypto::{
    DetachedSign1Provider, OpenedEncryptedDocuments, Sign1Evidence, Sign1Limits, Sign1Suite,
};
use zeroize::ZeroizeOnDrop;

/// Device signature verified over the exact opened credential and alternate transcript.
pub struct SsiEncryptedDeviceSignature<'a, T: ZeroizeOnDrop, E: Sign1Evidence> {
    opened: &'a OpenedEncryptedDocuments<'a>,
    content: &'a SsiMsoContentBindings<'a, T>,
    payload: &'a EncodedEncryptedDeviceAuthentication<'a>,
    evidence: E,
}

impl<T: ZeroizeOnDrop, E: Sign1Evidence> ZeroizeOnDrop for SsiEncryptedDeviceSignature<'_, T, E> {}

/// Verify an opened document with its issuer-authenticated device key. Only
/// plaintext owned by the supplied opening can produce a receipt.
/// # Errors
/// Returns fixed context, signature, cryptographic provider or plaintext errors.
pub fn verify_ssi_encrypted_device_signature<'a, T: ZeroizeOnDrop, P: DetachedSign1Provider>(
    provider: &'a P,
    opened: &'a OpenedEncryptedDocuments<'a>,
    content: &'a SsiMsoContentBindings<'a, T>,
    payload: &'a EncodedEncryptedDeviceAuthentication<'a>,
    allowed_suites: &'a [Sign1Suite],
    limits: Sign1Limits,
) -> Result<SsiEncryptedDeviceSignature<'a, T, P::Receipt<'a>>, VerificationError> {
    if !opened.contains_document(payload.document())? {
        return Err(Reason::ContextMismatch.into());
    }
    let evidence = crate::verify_ssi_device_signature::verify(
        provider,
        content,
        payload.document(),
        payload.as_encoded(),
        allowed_suites,
        limits,
    )?;
    Ok(SsiEncryptedDeviceSignature {
        opened,
        content,
        payload,
        evidence,
    })
}

impl<'a, T: ZeroizeOnDrop, E: Sign1Evidence> SsiEncryptedDeviceSignature<'a, T, E> {
    /// Borrow the protected original opening.
    #[must_use]
    pub const fn opened(&self) -> &'a OpenedEncryptedDocuments<'a> {
        self.opened
    }
    /// Borrow issuer authentication, exact item digests and device key authorizations.
    #[must_use]
    pub const fn content(&self) -> &'a SsiMsoContentBindings<'a, T> {
        self.content
    }
    /// Borrow the exact alternate payload and context.
    #[must_use]
    pub const fn payload(&self) -> &'a EncodedEncryptedDeviceAuthentication<'a> {
        self.payload
    }
    /// Borrow device signature evidence.
    #[must_use]
    pub const fn signature(&self) -> &E {
        &self.evidence
    }
}

impl<T: ZeroizeOnDrop, E: Sign1Evidence> core::fmt::Debug
    for SsiEncryptedDeviceSignature<'_, T, E>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiEncryptedDeviceSignature(REDACTED)")
    }
}
