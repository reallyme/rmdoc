// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{DocumentEncryptionErrorReason as Reason, DocumentRequestId, ReaderError};
use codec_cbor::general::{Item, MajorType};
use zeroize::ZeroizeOnDrop;

/// Local maximum groups in one response, independent of the document-array limit.
pub const MAX_ENCRYPTED_DOCUMENT_GROUPS: usize = 32;
const P256_ENCAPSULATION_BYTES: usize = 65;
const UNCOMPRESSED_SEC1_PREFIX: u8 = 0x04;
const GCM_TAG_BYTES: usize = 16;

/// One exact encrypted document group, with an unverified request reference.
/// It carries no document result until the ciphertext is opened and checked.
pub struct UnverifiedEncryptedDocuments<'a> {
    encoded: &'a [u8],
    enc: &'a [u8],
    ciphertext: &'a [u8],
    request_id: DocumentRequestId,
}

impl ZeroizeOnDrop for UnverifiedEncryptedDocuments<'_> {}

impl<'a> UnverifiedEncryptedDocuments<'a> {
    pub(crate) fn from_item(item: &Item<'a>) -> Result<Self, ReaderError> {
        if item.frame().header().major_type() != MajorType::Map {
            return Err(Reason::InvalidGroup.into());
        }
        let mut fields = item.children().map_err(map_codec_error)?;
        let (mut enc, mut ciphertext, mut request_id) = (None, None, None);
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key.frame().as_text().map_err(|_| Reason::InvalidGroup)?;
            let entry = fields
                .next()
                .ok_or(Reason::InvalidGroup)?
                .map_err(map_codec_error)?;
            let value = entry.frame();
            match name {
                "enc" => enc = Some(value.as_bytes().map_err(|_| Reason::InvalidGroup)?),
                "cipherText" => {
                    ciphertext = Some(value.as_bytes().map_err(|_| Reason::InvalidGroup)?);
                }
                "docRequestID" if value.header().major_type() == MajorType::Unsigned => {
                    request_id = Some(DocumentRequestId::new(
                        value.integer().map_err(map_codec_error)?.argument(),
                    ));
                }
                _ => return Err(Reason::InvalidGroup.into()),
            }
        }
        let enc = enc.ok_or(Reason::InvalidGroup)?;
        let ciphertext = ciphertext.ok_or(Reason::InvalidGroup)?;
        let request_id = request_id.ok_or(Reason::InvalidGroup)?;
        // DIS 12.6.4 selects DHKEM(P-256); its RFC 9180 enc is uncompressed.
        // This check is framing only. The HPKE provider must validate the point.
        if enc.len() != P256_ENCAPSULATION_BYTES || enc.first() != Some(&UNCOMPRESSED_SEC1_PREFIX) {
            return Err(Reason::InvalidEncapsulation.into());
        }
        if ciphertext.len() < GCM_TAG_BYTES {
            return Err(Reason::TruncatedCiphertext.into());
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            enc,
            ciphertext,
            request_id,
        })
    }

    /// Borrow the exact encrypted document map.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// Borrow the received serialized encapsulated P-256 key.
    #[must_use]
    pub const fn encapsulated_key(&self) -> &'a [u8] {
        self.enc
    }

    /// Borrow the complete received ciphertext and tag.
    #[must_use]
    pub const fn ciphertext(&self) -> &'a [u8] {
        self.ciphertext
    }

    /// Return the received zero-based DocRequestID before request association.
    #[must_use]
    pub const fn request_id(&self) -> DocumentRequestId {
        self.request_id
    }
}

pub(crate) fn validate_groups(item: &Item<'_>) -> Result<usize, ReaderError> {
    let header = item.frame().header();
    if header.major_type() != MajorType::Array {
        return Err(Reason::InvalidGroups.into());
    }
    let count = header
        .argument()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (1..=MAX_ENCRYPTED_DOCUMENT_GROUPS).contains(n))
        .ok_or(Reason::InvalidGroups)?;
    for child in item.children().map_err(map_codec_error)? {
        UnverifiedEncryptedDocuments::from_item(&child.map_err(map_codec_error)?)?;
    }
    Ok(count)
}

impl core::fmt::Debug for UnverifiedEncryptedDocuments<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedEncryptedDocuments(REDACTED)")
    }
}
