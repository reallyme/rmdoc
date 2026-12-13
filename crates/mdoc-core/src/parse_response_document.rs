// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::validate_response_consistency::check_document_consistency;
use crate::{
    BorrowedDocumentType, BoundEncryptedDocuments, ElementErrors, ErrorReason, IsoEncodingProfile,
    MAX_DEVICE_RESPONSE_ENCODED_BYTES, ReaderError, ResponseField, ResponseWireErrorReason,
    UnverifiedDeviceResponse, UnverifiedResponseDeviceSigned, UnverifiedResponseIssuerSigned,
    WireErrorReason,
};
use codec_cbor::general::{Item, ItemChildren, MajorType};

/// One exact document retaining its enclosing response and original array position.
///
/// Position is a response position, never an inferred request index. Duplicate
/// document types are preserved. COSE arrays, issuer/device authentication and
/// request/MSO/session association remain unverified. This is not acceptance.
///
/// A document cannot escape its actual parent response view:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, ReaderError, ResponseDocument, UnverifiedDeviceResponse};
/// fn invalid_document<'a>(
///     encoded: &'a [u8],
/// ) -> Result<Option<ResponseDocument<'a>>, ReaderError> {
///     let response =
///         UnverifiedDeviceResponse::parse::<1024>(encoded, IsoEncodingProfile::Iso2021)?;
///     response.document_at(0)
/// }
/// ```
pub struct ResponseDocument<'a> {
    response: &'a UnverifiedDeviceResponse<'a>,
    encrypted_group: Option<&'a BoundEncryptedDocuments<'a>>,
    position: usize,
    content: ParsedDocument<'a>,
}

pub(crate) struct ParsedDocument<'a> {
    encoded: &'a [u8],
    document_type: BorrowedDocumentType<'a>,
    issuer: UnverifiedResponseIssuerSigned<'a>,
    device: UnverifiedResponseDeviceSigned<'a>,
    errors: Option<ElementErrors<'a>>,
}
impl<'a> ParsedDocument<'a> {
    pub(crate) fn from_item(
        item: Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        if item.frame().header().major_type() != MajorType::Map {
            return Err(ResponseWireErrorReason::ExpectedMap(ResponseField::Document).into());
        }
        let mut fields = item.children().map_err(map_codec_error)?;
        let mut document_type = None;
        let mut issuer = None;
        let mut device = None;
        let mut errors = None;
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| ResponseWireErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            // Both response carriers pass whole-model CBOR validation before
            // this schema walk. Reuse the child receipts for the signed maps;
            // their bounded nested parsers still validate embedded CBOR.
            match name {
                "docType" => {
                    document_type = Some(BorrowedDocumentType::new(
                        value.frame().as_text().map_err(|_| {
                            ResponseWireErrorReason::ExpectedText(ResponseField::DocType)
                        })?,
                    )?)
                }
                "issuerSigned" => {
                    issuer = Some(UnverifiedResponseIssuerSigned::from_validated_item::<
                        MAX_DEVICE_RESPONSE_ENCODED_BYTES,
                    >(value, profile)?)
                }
                "deviceSigned" => {
                    device = Some(UnverifiedResponseDeviceSigned::from_validated_item::<
                        MAX_DEVICE_RESPONSE_ENCODED_BYTES,
                    >(value, profile)?)
                }
                "errors" => {
                    errors = Some(ElementErrors::parse::<MAX_DEVICE_RESPONSE_ENCODED_BYTES>(
                        value.frame().received_bytes(),
                        profile,
                    )?)
                }
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => {
                    return Err(
                        ResponseWireErrorReason::UnexpectedField(ResponseField::Document).into(),
                    );
                }
            }
        }
        let view = Self {
            encoded: item.frame().received_bytes(),
            document_type: document_type.ok_or(ResponseWireErrorReason::MissingField(
                ResponseField::DocType,
            ))?,
            issuer: issuer.ok_or(ResponseWireErrorReason::MissingField(
                ResponseField::IssuerSigned,
            ))?,
            device: device.ok_or(ResponseWireErrorReason::MissingField(
                ResponseField::DeviceSigned,
            ))?,
            errors,
        };
        check_document_consistency(&view.issuer, &view.device, view.errors.as_ref(), profile)?;
        Ok(view)
    }
    pub(crate) const fn document_type(&self) -> &BorrowedDocumentType<'a> {
        &self.document_type
    }
}

impl<'a> ResponseDocument<'a> {
    fn from_item(
        item: Item<'a>,
        response: &'a UnverifiedDeviceResponse<'a>,
        position: usize,
    ) -> Result<Self, ReaderError> {
        let content = ParsedDocument::from_item(item, response.encoding_profile())?;
        Ok(Self {
            response,
            encrypted_group: None,
            position,
            content,
        })
    }
    pub(crate) fn from_encrypted_item(
        item: Item<'a>,
        binding: &'a BoundEncryptedDocuments<'a>,
        position: usize,
    ) -> Result<Self, ReaderError> {
        let content = ParsedDocument::from_item(item, IsoEncodingProfile::Edition2Draft)?;
        Ok(Self {
            response: binding.response(),
            encrypted_group: Some(binding),
            position,
            content,
        })
    }

    /// Borrow the encrypted-group context, if this document comes from its plaintext.
    #[must_use]
    pub const fn encrypted_group(&self) -> Option<&'a BoundEncryptedDocuments<'a>> {
        self.encrypted_group
    }

    /// Borrow the actual parent response view, preserving its version/error context.
    #[must_use]
    pub const fn response(&self) -> &'a UnverifiedDeviceResponse<'a> {
        self.response
    }
    /// Return the position in the plain response array or the group plaintext array.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }
    /// Borrow the complete original document map.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.content.encoded
    }
    /// Borrow the exact typed document identifier without normalization.
    #[must_use]
    pub const fn document_type(&self) -> &BorrowedDocumentType<'a> {
        &self.content.document_type
    }
    /// Borrow the issuer container and its unverified COSE array.
    #[must_use]
    pub const fn issuer_signed(&self) -> &UnverifiedResponseIssuerSigned<'a> {
        &self.content.issuer
    }
    /// Borrow the device namespace component and unverified authentication choice.
    #[must_use]
    pub const fn device_signed(&self) -> &UnverifiedResponseDeviceSigned<'a> {
        &self.content.device
    }
    /// Borrow optional element reports from this exact document, retaining absence.
    #[must_use]
    pub const fn errors(&self) -> Option<&ElementErrors<'a>> {
        self.content.errors.as_ref()
    }
}
/// Fallible original-order plain documents, retaining the actual parent response.
pub struct ResponseDocuments<'a> {
    pub(crate) children: ItemChildren<'a>,
    pub(crate) response: &'a UnverifiedDeviceResponse<'a>,
    pub(crate) next: usize,
}
impl<'a> Iterator for ResponseDocuments<'a> {
    type Item = Result<ResponseDocument<'a>, ReaderError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|item| {
            let position = self.next;
            self.next = self
                .next
                .checked_add(1)
                .ok_or(ErrorReason::LengthOverflow)?;
            ResponseDocument::from_item(item.map_err(map_codec_error)?, self.response, position)
        })
    }
}
impl core::fmt::Debug for ResponseDocument<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResponseDocument(REDACTED)")
    }
}
