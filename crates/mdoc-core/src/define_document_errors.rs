// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    BorrowedDocumentType, DataHandlingErrorCode, IsoEncodingProfile, ReaderError,
    ResponseErrorReason, WireErrorReason,
};
use codec_cbor::general::{Item, ItemChildren, MajorType};
use zeroize::ZeroizeOnDrop;

/// Local encoded document-error collection cap, not an ISO limit.
pub const MAX_DOCUMENT_ERRORS_ENCODED_BYTES: usize = 65_536;
/// Local document-error entry cap, including repeated types, not an ISO limit.
pub const MAX_DOCUMENT_ERRORS: usize = 32;

/// Exact ordered peer reports for unreturned documents, without verification.
///
/// 2021 8.3.2.1.2.2 / DIS 10.3.7 use a nonempty array of single-pair
/// maps. The schema imposes no document-type uniqueness across array entries.
/// Repeated types retain their original order and consume the same work budget.
/// Request/returned-content association requires the complete response context.
///
/// The view cannot outlive its protected input owner:
/// ```compile_fail
/// use mdoc_core::{DocumentErrors, IsoEncodingProfile, ReaderError, SensitiveBytes};
/// fn invalid_errors() -> Result<DocumentErrors<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     DocumentErrors::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct DocumentErrors<'a> {
    model: Item<'a>,
    count: usize,
}
impl<'a> DocumentErrors<'a> {
    /// Validate all entry envelopes, document identifiers and full-range codes.
    ///
    /// # Errors
    /// Returns fixed CBOR, schema, identifier or local resource failures.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let model = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_DOCUMENT_ERRORS_ENCODED_BYTES),
        )?;
        let header = model.frame().header();
        if header.major_type() != MajorType::Array {
            return Err(ResponseErrorReason::ExpectedDocumentArray.into());
        }
        let count = usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
            .map_err(|_| ResponseErrorReason::TooManyDocumentErrors)?;
        if count == 0 {
            return Err(ResponseErrorReason::EmptyDocumentArray.into());
        }
        if count > MAX_DOCUMENT_ERRORS {
            return Err(ResponseErrorReason::TooManyDocumentErrors.into());
        }
        let view = Self { model, count };
        for entry in view.entries()? {
            entry?;
        }
        Ok(view)
    }
    /// Borrow the complete original array without sorting or collapsing reports.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.model.frame().received_bytes()
    }
    /// Return the bounded number of reports, including repeated document types.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.count
    }
    /// Iterate exact report entries in received order.
    ///
    /// # Errors
    /// Returns a fixed shared-receipt failure.
    pub fn entries(&self) -> Result<DocumentErrorEntries<'a>, ReaderError> {
        Ok(DocumentErrorEntries {
            children: self.model.children().map_err(map_codec_error)?,
        })
    }
}

/// One exact document identifier/code pair; its code is a peer report only.
pub struct DocumentErrorEntry<'a> {
    encoded: &'a [u8],
    document_type: BorrowedDocumentType<'a>,
    code: DataHandlingErrorCode<'a>,
}
impl<'a> DocumentErrorEntry<'a> {
    fn from_item(item: Item<'a>) -> Result<Self, ReaderError> {
        let header = item.frame().header();
        if header.major_type() != MajorType::Map {
            return Err(ResponseErrorReason::ExpectedDocumentMap.into());
        }
        if header.argument() != Some(1) {
            return Err(ResponseErrorReason::ExpectedSingleDocumentError.into());
        }
        let mut fields = item.children().map_err(map_codec_error)?;
        let label = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let document = label
            .frame()
            .as_text()
            .map_err(|_| ResponseErrorReason::ExpectedDocumentTypeText)?;
        let code = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        Ok(Self {
            encoded: item.frame().received_bytes(),
            document_type: BorrowedDocumentType::new(document)?,
            code: DataHandlingErrorCode::from_item(&code)?,
        })
    }
    /// Borrow the original single-pair map.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the exact typed document identifier.
    #[must_use]
    pub const fn document_type(&self) -> &BorrowedDocumentType<'a> {
        &self.document_type
    }
    /// Borrow the full-range peer-reported error code.
    #[must_use]
    pub const fn code(&self) -> &DataHandlingErrorCode<'a> {
        &self.code
    }
}
impl ZeroizeOnDrop for DocumentErrorEntry<'_> {}

/// Fallible document error reports in received order.
pub struct DocumentErrorEntries<'a> {
    children: ItemChildren<'a>,
}
impl<'a> Iterator for DocumentErrorEntries<'a> {
    type Item = Result<DocumentErrorEntry<'a>, ReaderError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children
            .next()
            .map(|item| DocumentErrorEntry::from_item(item.map_err(map_codec_error)?))
    }
}
impl core::fmt::Debug for DocumentErrors<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DocumentErrors(REDACTED)")
    }
}
impl core::fmt::Debug for DocumentErrorEntry<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DocumentErrorEntry(REDACTED)")
    }
}
