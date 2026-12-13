// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    DocumentErrors, ErrorReason, IsoEncodingProfile, ProtocolVersion, ReaderError,
    ResponseDocument, ResponseDocuments, ResponseField, ResponseStatus, ResponseWireErrorReason,
    UnverifiedEncryptedDocuments, WireErrorReason,
};
use codec_cbor::general::{Item, MajorType};

/// Local encoded response cap, not an ISO limit.
pub const MAX_DEVICE_RESPONSE_ENCODED_BYTES: usize = 1_048_576;
/// Local plain response document cap, not an ISO limit.
pub const MAX_RESPONSE_DOCUMENTS: usize = 32;

/// Exact plain-document response with unverified authentication and context.
///
/// 2021 8.3.2.1.2.2-.3 / DIS 10.3.2/.3/.6 require version/status,
/// nonempty optional document arrays, and no returned documents for nonzero
/// processing status. All known draft document carriers obey that exclusion.
/// Encrypted carriers require the explicit encrypted-aware parsing entry point.
/// Parsed COSE array envelopes and normal processing never prove authenticity.
///
/// The response cannot outlive its protected input:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, ReaderError, SensitiveBytes, UnverifiedDeviceResponse};
/// fn invalid_response() -> Result<UnverifiedDeviceResponse<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedDeviceResponse::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct UnverifiedDeviceResponse<'a> {
    encoded: &'a [u8],
    version: ProtocolVersion<'a>,
    status: ResponseStatus,
    documents: Option<Item<'a>>,
    document_count: usize,
    encrypted: Option<Item<'a>>,
    encrypted_count: usize,
    errors: Option<DocumentErrors<'a>>,
    profile: IsoEncodingProfile,
}
impl<'a> UnverifiedDeviceResponse<'a> {
    /// Validate the exact response envelope and every implemented plain document.
    ///
    /// Generic CBOR work remains in codec. Date/key/COSE semantics, status-list
    /// processing, request association and issuer/device authentication are not
    /// supplied by this wire boundary. Unsupported draft carriers return errors.
    ///
    /// # Errors
    /// Returns fixed shape/status/unsupported, nested-model or local-limit failures.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        Self::parse_model::<MAX_ENCODED_BYTES>(encoded, profile, false)
    }

    /// Inspect a draft response containing plain or encrypted document groups.
    /// Existing plain response consumers use `parse`, which rejects encrypted groups.
    /// # Errors
    /// Returns fixed wire, resource or encrypted-group structure errors.
    pub fn parse_with_encrypted_documents<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
    ) -> Result<Self, ReaderError> {
        Self::parse_model::<MAX_ENCODED_BYTES>(encoded, IsoEncodingProfile::Edition2Draft, true)
    }

    fn parse_model<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
        allow_encrypted: bool,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_ENCODED_BYTES.min(MAX_DEVICE_RESPONSE_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let model = validate_model(encoded, profile, ceiling)?;
        if model.frame().header().major_type() != MajorType::Map {
            return Err(ResponseWireErrorReason::ExpectedMap(ResponseField::Response).into());
        }
        let mut fields = model.children().map_err(map_codec_error)?;
        let mut version = None;
        let mut status = None;
        let mut documents = None;
        let mut errors = None;
        let mut zk = false;
        let mut encrypted = None;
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
            match name {
                "version" => {
                    version = Some(ProtocolVersion::parse(value.frame().as_text().map_err(
                        |_| ResponseWireErrorReason::ExpectedText(ResponseField::Version),
                    )?)?)
                }
                "status" => {
                    if value.frame().header().major_type() != MajorType::Unsigned {
                        return Err(ResponseWireErrorReason::InvalidStatus.into());
                    }
                    status = Some(ResponseStatus::from_code(
                        value.frame().integer().map_err(map_codec_error)?.argument(),
                    )?);
                }
                "documents" => documents = Some(value),
                "documentErrors" => {
                    errors = Some(DocumentErrors::parse::<MAX_ENCODED_BYTES>(
                        value.frame().received_bytes(),
                        profile,
                    )?)
                }
                "zkDocuments" if profile == IsoEncodingProfile::Edition2Draft => zk = true,
                "encryptedDocuments" if profile == IsoEncodingProfile::Edition2Draft => {
                    encrypted = Some(value)
                }
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => {
                    return Err(
                        ResponseWireErrorReason::UnexpectedField(ResponseField::Response).into(),
                    );
                }
            }
        }
        let version = version.ok_or(ResponseWireErrorReason::MissingField(
            ResponseField::Version,
        ))?;
        let status = status.ok_or(ResponseWireErrorReason::MissingField(ResponseField::Status))?;
        // Presence matters: normalizing an empty/null carrier to absence would
        // bypass 2021 8.3.2.1.2.3 / DIS 10.3.6's no-documents error invariant.
        if status != ResponseStatus::NormalProcessing
            && (documents.is_some() || zk || encrypted.is_some())
        {
            return Err(ResponseWireErrorReason::DocumentsWithErrorStatus.into());
        }
        if zk {
            return Err(ResponseWireErrorReason::UnsupportedZkDocuments.into());
        }
        if encrypted.is_some() && !allow_encrypted {
            return Err(ResponseWireErrorReason::UnsupportedEncryptedDocuments.into());
        }
        let document_count = match documents.as_ref() {
            Some(array) => {
                let header = array.frame().header();
                if header.major_type() != MajorType::Array {
                    return Err(
                        ResponseWireErrorReason::ExpectedArray(ResponseField::Documents).into(),
                    );
                }
                let count =
                    usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
                        .map_err(|_| ResponseWireErrorReason::TooManyDocuments)?;
                if count == 0 {
                    return Err(ResponseWireErrorReason::EmptyDocuments.into());
                }
                if count > MAX_RESPONSE_DOCUMENTS {
                    return Err(ResponseWireErrorReason::TooManyDocuments.into());
                }
                count
            }
            None => 0,
        };
        let encrypted_count = encrypted
            .as_ref()
            .map(crate::parse_encrypted_documents::validate_groups)
            .transpose()?
            .unwrap_or(0);
        let view = Self {
            encoded,
            version,
            status,
            documents,
            document_count,
            encrypted,
            encrypted_count,
            errors,
            profile,
        };
        if let Some(documents) = view.documents()? {
            for document in documents {
                document?;
            }
        }
        Ok(view)
    }
    /// Borrow the complete original response, including ignored draft RFU fields.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow original response version metadata without establishing support.
    #[must_use]
    pub const fn version(&self) -> ProtocolVersion<'a> {
        self.version
    }
    /// Return peer processing status, never a document-verification result.
    #[must_use]
    pub const fn status(&self) -> ResponseStatus {
        self.status
    }
    /// Return the checked plain document count, zero when the array is absent.
    #[must_use]
    pub const fn document_count(&self) -> usize {
        self.document_count
    }
    /// Return the number of exact encrypted record groups.
    #[must_use]
    pub const fn encrypted_document_count(&self) -> usize {
        self.encrypted_count
    }

    /// Borrow an encrypted group by array position, independent of its DocRequestID.
    /// # Errors
    /// Returns fixed shared-receipt or encrypted-map errors.
    pub fn encrypted_document_at(
        &self,
        position: usize,
    ) -> Result<Option<UnverifiedEncryptedDocuments<'a>>, ReaderError> {
        if position >= self.encrypted_count {
            return Ok(None);
        }
        let item = self
            .encrypted
            .as_ref()
            .ok_or(WireErrorReason::ProviderContract)?
            .children()
            .map_err(map_codec_error)?
            .nth(position)
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        Ok(Some(UnverifiedEncryptedDocuments::from_item(&item)?))
    }

    /// Borrow optional document-error reports belonging to this exact response.
    #[must_use]
    pub const fn document_errors(&self) -> Option<&DocumentErrors<'a>> {
        self.errors.as_ref()
    }
    /// Return the explicit received encoding target.
    #[must_use]
    pub const fn encoding_profile(&self) -> IsoEncodingProfile {
        self.profile
    }
    /// Iterate exact plain documents while retaining the actual parent response.
    ///
    /// # Errors
    /// Returns fixed shared-receipt or nested-document failures.
    pub fn documents(&self) -> Result<Option<ResponseDocuments<'_>>, ReaderError> {
        self.documents
            .as_ref()
            .map(|array| {
                Ok(ResponseDocuments {
                    children: array.children().map_err(map_codec_error)?,
                    response: self,
                    next: 0,
                })
            })
            .transpose()
    }
    /// Find one plain document by response position; out-of-range is absent.
    ///
    /// # Errors
    /// Returns fixed shared-receipt or nested-document failures.
    pub fn document_at(
        &self,
        position: usize,
    ) -> Result<Option<ResponseDocument<'_>>, ReaderError> {
        if position >= self.document_count {
            return Ok(None);
        }
        if let Some(documents) = self.documents()? {
            for document in documents {
                let document = document?;
                if document.position() == position {
                    return Ok(Some(document));
                }
            }
        }
        Err(WireErrorReason::ProviderContract.into())
    }
}
impl core::fmt::Debug for UnverifiedDeviceResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedDeviceResponse(REDACTED)")
    }
}
