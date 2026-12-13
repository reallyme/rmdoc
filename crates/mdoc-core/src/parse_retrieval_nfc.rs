// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_retrieval_options::{fields, label, uint};
use crate::validate_iso_cbor::map_codec_error;
use crate::{
    IsoEncodingProfile, ReaderError, RetrievalErrorReason, RetrievalField, WireErrorReason,
};
use codec_cbor::general::Item;

/// ISO short/extended command-data lower bound, in bytes.
pub const MIN_NFC_COMMAND_DATA_BYTES: u32 = 255;
/// ISO extended command-data upper bound, in bytes.
pub const MAX_NFC_COMMAND_DATA_BYTES: u32 = 65_535;
/// ISO short response-data lower bound, in bytes.
pub const MIN_NFC_RESPONSE_DATA_BYTES: u32 = 256;
/// ISO extended response-data upper bound, in bytes.
pub const MAX_NFC_RESPONSE_DATA_BYTES: u32 = 65_536;

/// Exact QR-advertised NFC options, without transport selection or authentication.
///
/// 2021 8.3.3.1.2 / DIS 11.2 require respecting the peer's command and
/// response data limits. These are data-field lengths, not complete APDU sizes.
/// Effective sizes must also respect reader/platform capabilities at exchange time.
pub struct NfcRetrievalOptions<'a> {
    encoded: &'a [u8],
    command: u32,
    response: u32,
}
impl<'a> NfcRetrievalOptions<'a> {
    pub(crate) fn from_item(
        item: Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let mut entries = fields(&item)?;
        let mut command = None;
        let mut response = None;
        while let Some(key) = entries.next() {
            let key = label(&key.map_err(map_codec_error)?)?;
            let value = entries
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match key {
                0 => command = Some(uint(&value, RetrievalField::CommandLimit)?),
                1 => response = Some(uint(&value, RetrievalField::ResponseLimit)?),
                // DIS 8.3 / Annex H permit unknown uint RFU options. Known
                // capacity fields still require their specified type/range.
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => return Err(RetrievalErrorReason::UnexpectedOption.into()),
            }
        }
        let command = command.ok_or(RetrievalErrorReason::MissingOption(
            RetrievalField::CommandLimit,
        ))?;
        let response = response.ok_or(RetrievalErrorReason::MissingOption(
            RetrievalField::ResponseLimit,
        ))?;
        let command =
            u32::try_from(command).map_err(|_| RetrievalErrorReason::InvalidCommandLimit)?;
        let response =
            u32::try_from(response).map_err(|_| RetrievalErrorReason::InvalidResponseLimit)?;
        if !(MIN_NFC_COMMAND_DATA_BYTES..=MAX_NFC_COMMAND_DATA_BYTES).contains(&command) {
            return Err(RetrievalErrorReason::InvalidCommandLimit.into());
        }
        if !(MIN_NFC_RESPONSE_DATA_BYTES..=MAX_NFC_RESPONSE_DATA_BYTES).contains(&response) {
            return Err(RetrievalErrorReason::InvalidResponseLimit.into());
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            command,
            response,
        })
    }
    /// Borrow the original map without reconstructing it.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Return the advertised command-data limit, excluding APDU framing.
    #[must_use]
    pub const fn max_command_data_bytes(&self) -> u32 {
        self.command
    }
    /// Return the advertised response-data limit, excluding APDU framing.
    #[must_use]
    pub const fn max_response_data_bytes(&self) -> u32 {
        self.response
    }
}
impl core::fmt::Debug for NfcRetrievalOptions<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NfcRetrievalOptions(REDACTED)")
    }
}
