// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_nfc_carrier::check_peer_capacities;
use crate::{NfcCarrierConfiguration, NfcError, NfcErrorReason};
use mdoc_core::{MAX_NFC_COMMAND_DATA_BYTES, MAX_NFC_RESPONSE_DATA_BYTES, NfcRetrievalOptions};
const SHORT_COMMAND_BYTES: u32 = 255;
const SHORT_RESPONSE_BYTES: u32 = 256;

/// Native data-field limits normalized by an adapter, excluding framing/status bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeNfcCapabilities {
    command: u32,
    response: u32,
    extended: bool,
}
impl NativeNfcCapabilities {
    /// Validate explicit platform limits; never infer extended support from I/O failure.
    /// # Errors
    /// Returns NativeCapacity for zero or unrepresentable data-field capacities.
    pub fn new(
        command_data_bytes: u32,
        response_data_bytes: u32,
        extended: bool,
    ) -> Result<Self, NfcError> {
        if !(1..=MAX_NFC_COMMAND_DATA_BYTES).contains(&command_data_bytes)
            || !(1..=MAX_NFC_RESPONSE_DATA_BYTES).contains(&response_data_bytes)
        {
            return Err(NfcErrorReason::NativeCapacity.into());
        }
        Ok(Self {
            command: command_data_bytes,
            response: response_data_bytes,
            extended,
        })
    }
}
/// Effective limits for a native ISO-DEP/ENVELOPE adapter, not an APDU implementation.
/// The adapter owns data-object 53 framing, command/response chaining and physical I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NfcExchangePlan {
    command: u32,
    response: u32,
    extended: bool,
}
impl NfcExchangePlan {
    /// Intersect actual native capacities with NFC-carrier peer capacities.
    /// # Errors
    /// Returns a fixed peer/native-capacity reason if the intersection cannot be used.
    pub fn from_carrier(
        peer: &NfcCarrierConfiguration<'_>,
        native: NativeNfcCapabilities,
    ) -> Result<Self, NfcError> {
        Self::new(
            peer.max_command_data_bytes(),
            peer.max_response_data_bytes(),
            native,
        )
    }
    /// Intersect actual native capacities with QR-advertised NFC options.
    /// # Errors
    /// Returns a fixed peer/native-capacity reason if the intersection cannot be used.
    pub fn from_qr(
        peer: &NfcRetrievalOptions<'_>,
        native: NativeNfcCapabilities,
    ) -> Result<Self, NfcError> {
        Self::new(
            peer.max_command_data_bytes(),
            peer.max_response_data_bytes(),
            native,
        )
    }
    fn new(command: u32, response: u32, native: NativeNfcCapabilities) -> Result<Self, NfcError> {
        check_peer_capacities(command, response)?;
        let command = command.min(native.command);
        let response = response.min(native.response);
        let (command, response) = if native.extended {
            (command, response)
        } else {
            (
                command.min(SHORT_COMMAND_BYTES),
                response.min(SHORT_RESPONSE_BYTES),
            )
        };
        Ok(Self {
            command,
            response,
            extended: native.extended,
        })
    }
    /// Maximum ENVELOPE command-data fragment size; excludes APDU header/length fields.
    #[must_use]
    pub const fn command_data_bytes(self) -> u32 {
        self.command
    }
    /// Maximum response data including object 53 fragments, excluding status words.
    #[must_use]
    pub const fn response_data_bytes(self) -> u32 {
        self.response
    }
    /// Whether the native adapter has explicitly established extended-length support.
    #[must_use]
    pub const fn extended_length_supported(self) -> bool {
        self.extended
    }
}
