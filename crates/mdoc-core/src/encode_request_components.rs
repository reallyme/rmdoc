// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    DocumentRequestId, EncodedDeviceRequest, IsoEncodingProfile, MAX_DEVICE_REQUEST_ENCODED_BYTES,
    ReaderError, RequestPlanProfile, WireErrorReason,
};
use codec_cbor::general::Item;

impl EncodedDeviceRequest<'_> {
    /// Borrow the complete ItemsRequestBytes at the actual request-array index.
    /// No reconstruction, deduplication or document-type matching is performed.
    ///
    /// Output remains tied to the protected encoding owner:
    /// ```compile_fail
    /// use mdoc_core::{DocumentRequestId, EncodedDeviceRequest, ReaderError};
    /// fn invalid<'a>(owner: EncodedDeviceRequest<'a>) -> Result<&'a [u8], ReaderError> {
    ///     owner.items_request_bytes(DocumentRequestId::new(0))
    /// }
    /// ```
    /// # Errors
    /// Returns a fixed invalid-index, codec resource or provider-contract reason.
    pub fn items_request_bytes(&self, id: DocumentRequestId) -> Result<&[u8], ReaderError> {
        self.plan().document(id)?;
        let (documents, _) = self.components()?;
        let index = usize::try_from(id.value()).map_err(|_| WireErrorReason::ProviderContract)?;
        let document = documents
            .children()
            .map_err(map_codec_error)?
            .nth(index)
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        Ok(items_request(&document)?.frame().received_bytes())
    }

    /// Borrow exact optional DeviceRequestInfoBytes from this encoded request.
    /// This does not authenticate the information or prove that it was delivered.
    /// # Errors
    /// Returns a fixed codec resource or provider-contract reason.
    pub fn device_request_info_bytes(&self) -> Result<Option<&[u8]>, ReaderError> {
        Ok(self
            .components()?
            .1
            .map(|info| info.frame().received_bytes()))
    }

    pub(crate) fn components(&self) -> Result<(Item<'_>, Option<Item<'_>>), ReaderError> {
        let profile = match self.plan().profile() {
            RequestPlanProfile::Iso2021 => IsoEncodingProfile::Iso2021,
            RequestPlanProfile::Edition2Draft => IsoEncodingProfile::Edition2Draft,
        };
        let root = validate_model(self.as_encoded(), profile, MAX_DEVICE_REQUEST_ENCODED_BYTES)?;
        let mut fields = root.children().map_err(map_codec_error)?;
        let (mut documents, mut info) = (None, None);
        while let Some(label) = fields.next() {
            let label = label.map_err(map_codec_error)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match label.frame().as_text().map_err(map_codec_error)? {
                "docRequests" => documents = Some(value),
                "deviceRequestInfo" => info = Some(value),
                _ => {}
            }
        }
        Ok((documents.ok_or(WireErrorReason::ProviderContract)?, info))
    }
}

pub(crate) fn items_request<'a>(document: &Item<'a>) -> Result<Item<'a>, ReaderError> {
    let mut fields = document.children().map_err(map_codec_error)?;
    while let Some(label) = fields.next() {
        let label = label.map_err(map_codec_error)?;
        let value = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        if label.frame().as_text().map_err(map_codec_error)? == "itemsRequest" {
            return Ok(value);
        }
    }
    // Only the private request encoder constructs this owner. Missing generated
    // fields indicate a contract failure, never an alternative caller request.
    Err(WireErrorReason::ProviderContract.into())
}
