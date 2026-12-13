// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{DocumentEncryptionErrorReason as Reason, IsoEncodingProfile, ReaderError, Tag24Bytes};
use codec_cbor::general::{Item, MajorType};
use zeroize::ZeroizeOnDrop;

/// Local encoded request parameter limit, including any recipient certificates.
pub const MAX_ENCRYPTION_PARAMETERS_BYTES: usize = 32_768;

/// Exact draft EncryptionParametersBytes and its unverified public COSE_Key.
/// The key owner must separately validate its curve, usage and public material.
/// A carried certificate list does not provide an authenticated recipient.
pub struct EncryptionParametersBytes<'a> {
    wrapper: Tag24Bytes<'a>,
    recipient: &'a [u8],
    nonce: Option<&'a [u8]>,
    certificates: Option<&'a [u8]>,
}

impl ZeroizeOnDrop for EncryptionParametersBytes<'_> {}

impl<'a> EncryptionParametersBytes<'a> {
    /// Parse the original tagged bytes according to DIS 8.3 and 10.2.4.
    /// The entire received value supplies the second transcript slot in 12.6.4.
    /// # Errors
    /// Returns fixed size, CBOR framing, profile or parameter-shape errors.
    pub fn parse<const MAX_BYTES: usize>(encoded: &'a [u8]) -> Result<Self, ReaderError> {
        let ceiling = MAX_BYTES.min(MAX_ENCRYPTION_PARAMETERS_BYTES);
        if encoded.len() > ceiling {
            return Err(crate::ErrorReason::InputTooLarge.into());
        }
        let wrapper = Tag24Bytes::parse::<MAX_BYTES>(encoded)?;
        wrapper.require_preferred_headers()?;
        let map = validate_model(
            wrapper.as_payload(),
            IsoEncodingProfile::Edition2Draft,
            ceiling,
        )?;
        if map.frame().header().major_type() != MajorType::Map {
            return Err(Reason::InvalidParameters.into());
        }
        let mut fields = map.children().map_err(map_codec_error)?;
        let (mut recipient, mut nonce, mut certificates) = (None, None, None);
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| Reason::InvalidParameters)?;
            let value = fields
                .next()
                .ok_or(Reason::InvalidParameters)?
                .map_err(map_codec_error)?;
            match name {
                "recipientPublicKey" => {
                    if value.frame().header().major_type() != MajorType::Map {
                        return Err(Reason::InvalidParameters.into());
                    }
                    recipient = Some(value.frame().received_bytes());
                }
                "nonce" => {
                    nonce = Some(
                        value
                            .frame()
                            .as_bytes()
                            .map_err(|_| Reason::InvalidParameters)?,
                    );
                }
                "recipientCertificate" => {
                    validate_certificate_list(&value)?;
                    certificates = Some(value.frame().received_bytes());
                }
                // RFU values still passed the shared draft encoding check.
                _ => {}
            }
        }
        Ok(Self {
            wrapper,
            recipient: recipient.ok_or(Reason::InvalidParameters)?,
            nonce,
            certificates,
        })
    }

    /// Borrow the entire tag, byte-string header and parameter map.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.wrapper.as_encoded()
    }

    /// Borrow the unverified recipient COSE_Key map, including optional metadata.
    #[must_use]
    pub const fn recipient_key_cbor(&self) -> &'a [u8] {
        self.recipient
    }

    /// Borrow the optional literal nonce bytes.
    #[must_use]
    pub const fn nonce(&self) -> Option<&'a [u8]> {
        self.nonce
    }

    /// Borrow the optional unverified certificate array as received.
    #[must_use]
    pub const fn recipient_certificates_cbor(&self) -> Option<&'a [u8]> {
        self.certificates
    }
}

fn validate_certificate_list(item: &Item<'_>) -> Result<(), ReaderError> {
    let header = item.frame().header();
    if header.major_type() != MajorType::Array || header.argument() == Some(0) {
        return Err(Reason::InvalidParameters.into());
    }
    for entry in item.children().map_err(map_codec_error)? {
        let entry = entry.map_err(map_codec_error)?;
        let bytes = entry
            .frame()
            .as_bytes()
            .map_err(|_| Reason::InvalidParameters)?;
        if bytes.is_empty() {
            return Err(Reason::InvalidParameters.into());
        }
    }
    Ok(())
}

impl core::fmt::Debug for EncryptionParametersBytes<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncryptionParametersBytes(REDACTED)")
    }
}
