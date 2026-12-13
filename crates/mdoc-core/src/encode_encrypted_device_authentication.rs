// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::encode_device_authentication::encode_for_transcript;
use crate::{
    BoundEncryptedDocuments, DeviceAuthenticationErrorReason, ReaderError, ResponseDocument,
};
use codec_cbor::general::EncodedCbor;
use zeroize::ZeroizeOnDrop;

/// Exact device-authentication payload using an encrypted group's alternate transcript.
pub struct EncodedEncryptedDeviceAuthentication<'a> {
    encoded: EncodedCbor,
    document: &'a ResponseDocument<'a>,
    binding: &'a BoundEncryptedDocuments<'a>,
}

impl ZeroizeOnDrop for EncodedEncryptedDeviceAuthentication<'_> {}

/// Encode the detached payload according to DIS 12.6.4. Device
/// authentication and HPKE use the same raw transcript array containing the
/// emitted EncryptionParametersBytes in the reader key slot.
/// # Errors
/// Returns fixed context, output-limit or shared-codec errors.
pub fn encode_encrypted_device_authentication<'a, const MAX_BYTES: usize>(
    document: &'a ResponseDocument<'a>,
) -> Result<EncodedEncryptedDeviceAuthentication<'a>, ReaderError> {
    let binding = document
        .encrypted_group()
        .ok_or(DeviceAuthenticationErrorReason::ContextMismatch)?;
    Ok(EncodedEncryptedDeviceAuthentication {
        encoded: encode_for_transcript::<MAX_BYTES>(document, binding.info())?,
        document,
        binding,
    })
}

impl<'a> EncodedEncryptedDeviceAuthentication<'a> {
    /// Borrow the complete tagged DeviceAuthenticationBytes.
    #[must_use]
    pub fn as_encoded(&self) -> &[u8] {
        self.encoded.as_bytes()
    }
    /// Borrow the original document used for authentication.
    #[must_use]
    pub const fn document(&self) -> &'a ResponseDocument<'a> {
        self.document
    }
    /// Borrow the original request, group and session binding.
    #[must_use]
    pub const fn binding(&self) -> &'a BoundEncryptedDocuments<'a> {
        self.binding
    }
}

impl core::fmt::Debug for EncodedEncryptedDeviceAuthentication<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncodedEncryptedDeviceAuthentication(REDACTED)")
    }
}
