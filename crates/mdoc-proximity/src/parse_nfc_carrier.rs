// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{NfcError, NfcErrorReason};
use mdoc_core::{
    MAX_NFC_COMMAND_DATA_BYTES, MAX_NFC_RESPONSE_DATA_BYTES, MIN_NFC_COMMAND_DATA_BYTES,
    MIN_NFC_RESPONSE_DATA_BYTES,
};
const CARRIER_TYPE: &[u8] = b"iso.org:18013:nfc";
const CARRIER_ID: &[u8] = b"nfc";
const CARRIER_VERSION: u8 = 1;
const COMMAND_TYPE: u8 = 1;
const RESPONSE_TYPE: u8 = 2;
/// Local carrier work bound, not a limit specified by ISO.
pub const MAX_NFC_CARRIER_BYTES: usize = 64;
const MAX_INTEGER_BYTES: usize = 4;
const INTEGER_RADIX: u32 = 256;

/// Exact borrowed ISO NFC carrier payload interpreted after native NDEF parsing.
/// Native acquisition must supply an External Type record and the actual matching
/// alternative-carrier reference from the same Handover Select. This type validates
/// the projected type/ID/reference and payload; it does not parse or authenticate NDEF.
pub struct NfcCarrierConfiguration<'a> {
    payload: &'a [u8],
    command: u32,
    response: u32,
}
impl<'a> NfcCarrierConfiguration<'a> {
    /// Validate 2021 8.2.2.2/table 6 / DIS 9.2.2/table 1 record relationships.
    /// # Errors
    /// Returns fixed record, version, field, work-bound and peer-capacity reasons.
    pub fn from_native_record(
        type_name: &[u8],
        id: &[u8],
        alternative_reference: &[u8],
        payload: &'a [u8],
    ) -> Result<Self, NfcError> {
        if type_name != CARRIER_TYPE || id != CARRIER_ID || alternative_reference != CARRIER_ID {
            return Err(NfcErrorReason::RecordBinding.into());
        }
        if payload.len() > MAX_NFC_CARRIER_BYTES {
            return Err(NfcErrorReason::PayloadLimit.into());
        }
        let (&version, mut remaining) = payload.split_first().ok_or(NfcErrorReason::Truncated)?;
        if version != CARRIER_VERSION {
            return Err(NfcErrorReason::Version.into());
        }
        let (mut command, mut response) = (None, None);
        while !remaining.is_empty() {
            let (&length, tail) = remaining.split_first().ok_or(NfcErrorReason::Truncated)?;
            let field_length = usize::from(length);
            // ISO's length includes the type octet, followed by an unsigned value.
            // The four-byte ceiling is local hardening; leading zeros are allowed.
            let value_length = field_length
                .checked_sub(1)
                .ok_or(NfcErrorReason::FieldLength)?;
            if !(1..=MAX_INTEGER_BYTES).contains(&value_length) {
                return Err(NfcErrorReason::FieldLength.into());
            }
            let field = tail.get(..field_length).ok_or(NfcErrorReason::Truncated)?;
            remaining = tail.get(field_length..).ok_or(NfcErrorReason::Truncated)?;
            let (&kind, value) = field.split_first().ok_or(NfcErrorReason::Truncated)?;
            if kind == RESPONSE_TYPE && command.is_none() {
                return Err(NfcErrorReason::FieldOrder.into());
            }
            let mut decoded = 0u32;
            for byte in value {
                decoded = decoded
                    .checked_mul(INTEGER_RADIX)
                    .and_then(|v| v.checked_add(u32::from(*byte)))
                    .ok_or(NfcErrorReason::FieldLength)?;
            }
            let target = match kind {
                COMMAND_TYPE => &mut command,
                RESPONSE_TYPE => &mut response,
                _ => return Err(NfcErrorReason::UnknownField.into()),
            };
            if target.replace(decoded).is_some() {
                return Err(NfcErrorReason::DuplicateField.into());
            }
        }
        let command = command.ok_or(NfcErrorReason::MissingField)?;
        let response = response.ok_or(NfcErrorReason::MissingField)?;
        check_peer_capacities(command, response)?;
        Ok(Self {
            payload,
            command,
            response,
        })
    }
    /// Borrow exact carrier bytes; NDEF and handover owners remain with acquisition.
    #[must_use]
    pub const fn as_payload(&self) -> &'a [u8] {
        self.payload
    }
    /// Maximum command data bytes advertised by the mdoc, excluding APDU framing.
    #[must_use]
    pub const fn max_command_data_bytes(&self) -> u32 {
        self.command
    }
    /// Maximum response data bytes advertised by the mdoc, excluding status words.
    #[must_use]
    pub const fn max_response_data_bytes(&self) -> u32 {
        self.response
    }
}
pub(crate) fn check_peer_capacities(command: u32, response: u32) -> Result<(), NfcError> {
    if !(MIN_NFC_COMMAND_DATA_BYTES..=MAX_NFC_COMMAND_DATA_BYTES).contains(&command)
        || !(MIN_NFC_RESPONSE_DATA_BYTES..=MAX_NFC_RESPONSE_DATA_BYTES).contains(&response)
    {
        return Err(NfcErrorReason::PeerCapacity.into());
    }
    Ok(())
}
impl core::fmt::Debug for NfcCarrierConfiguration<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NfcCarrierConfiguration(REDACTED)")
    }
}
