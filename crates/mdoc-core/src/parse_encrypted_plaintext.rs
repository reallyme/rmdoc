// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_response_document::ParsedDocument;
use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    BoundEncryptedDocuments, DocumentEncryptionErrorReason as Reason, IsoEncodingProfile,
    MAX_DEVICE_RESPONSE_ENCODED_BYTES, MAX_RESPONSE_DOCUMENTS, ReaderError, ResponseDocument,
    ResponseWireErrorReason, WireErrorReason,
};
use codec_cbor::general::{Item, MajorType};
use zeroize::ZeroizeOnDrop;

/// Exact draft plaintext wire view. Documents remain unverified even when the
/// plaintext was opened by the HPKE provider.
pub struct UnverifiedEncryptedPlaintext<'a> {
    encoded: &'a [u8],
    documents: Option<Item<'a>>,
    count: usize,
}

impl ZeroizeOnDrop for UnverifiedEncryptedPlaintext<'_> {}

impl<'a> UnverifiedEncryptedPlaintext<'a> {
    /// Parse the complete draft plaintext and validate every plain document shape.
    /// The expected type comes from the DocRequest selected by the received group.
    /// # Errors
    /// Returns fixed limits, shape, document type or unsupported-carrier errors.
    pub fn parse(encoded: &'a [u8], expected_doc_type: &str) -> Result<Self, ReaderError> {
        const PROFILE: IsoEncodingProfile = IsoEncodingProfile::Edition2Draft;
        let root = validate_model(encoded, PROFILE, MAX_DEVICE_RESPONSE_ENCODED_BYTES)?;
        if root.frame().header().major_type() != MajorType::Map {
            return Err(Reason::InvalidPlaintext.into());
        }
        let mut fields = root.children().map_err(map_codec_error)?;
        let mut documents = None;
        let mut count = 0;
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| Reason::InvalidPlaintext)?;
            let item = fields
                .next()
                .ok_or(Reason::InvalidPlaintext)?
                .map_err(map_codec_error)?;
            match name {
                "documents" => {
                    let header = item.frame().header();
                    if header.major_type() != MajorType::Array {
                        return Err(Reason::InvalidPlaintext.into());
                    }
                    count = header
                        .argument()
                        .and_then(|n| usize::try_from(n).ok())
                        .filter(|n| (1..=MAX_RESPONSE_DOCUMENTS).contains(n))
                        .ok_or(Reason::InvalidPlaintext)?;
                    for child in item.children().map_err(map_codec_error)? {
                        let document =
                            ParsedDocument::from_item(child.map_err(map_codec_error)?, PROFILE)?;
                        if document.document_type().as_str() != expected_doc_type {
                            return Err(Reason::InvalidPlaintext.into());
                        }
                    }
                    documents = Some(item);
                }
                "zkDocuments" => return Err(ResponseWireErrorReason::UnsupportedZkDocuments.into()),
                // Announced RFU extensions are checked for generic draft encoding.
                _ => {}
            }
        }
        Ok(Self {
            encoded,
            documents,
            count,
        })
    }

    /// Borrow exact decrypted bytes for audit or further verification.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// Return the number of plain documents.
    #[must_use]
    pub const fn document_count(&self) -> usize {
        self.count
    }

    /// Borrow one document map with the received bytes and order intact.
    /// # Errors
    /// Returns a fixed error if a shared codec receipt is inconsistent.
    pub fn document_cbor_at(&self, index: usize) -> Result<Option<&'a [u8]>, ReaderError> {
        Ok(self
            .document_item_at(index)?
            .map(|item| item.frame().received_bytes()))
    }

    /// Interpret one document in its stated group context. Opening and verification
    /// APIs independently check that the span comes from their protected plaintext.
    /// # Errors
    /// Returns fixed wire or group/type mismatch reasons.
    pub fn document_at(
        &self,
        binding: &'a BoundEncryptedDocuments<'a>,
        index: usize,
    ) -> Result<Option<ResponseDocument<'a>>, ReaderError> {
        let Some(item) = self.document_item_at(index)? else {
            return Ok(None);
        };
        let document = ResponseDocument::from_encrypted_item(item, binding, index)?;
        let selection = binding
            .request()
            .plan()
            .document(binding.group().request_id())?;
        if selection.document_type().as_str() != document.document_type().as_str() {
            return Err(Reason::InvalidPlaintext.into());
        }
        Ok(Some(document))
    }

    fn document_item_at(&self, index: usize) -> Result<Option<Item<'a>>, ReaderError> {
        if index >= self.count {
            return Ok(None);
        }
        let item = self
            .documents
            .as_ref()
            .ok_or(WireErrorReason::ProviderContract)?
            .children()
            .map_err(map_codec_error)?
            .nth(index)
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        Ok(Some(item))
    }
}

impl core::fmt::Debug for UnverifiedEncryptedPlaintext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedEncryptedPlaintext(REDACTED)")
    }
}
