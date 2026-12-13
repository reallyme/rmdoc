// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_proximity::{NativeNfcCapabilities, NfcCarrierConfiguration, NfcExchangePlan};

/// Exercise bounded ISO carrier payloads and effective native exchange capacities.
/// Generic NDEF/APDU decoding remains outside this reader-domain oracle.
/// # Errors
/// Returns fixed preservation, resource, capability-intersection or rejection failures.
pub fn exercise_proximity_nfc(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    if let Ok(carrier) =
        NfcCarrierConfiguration::from_native_record(b"iso.org:18013:nfc", b"nfc", b"nfc", input)
    {
        if carrier.as_payload() != input {
            return Err(InvariantReason::BytePreservation.into());
        }
        let command = carrier.max_command_data_bytes();
        let response = carrier.max_response_data_bytes();
        if !(255..=65535).contains(&command) || !(256..=65536).contains(&response) {
            return Err(InvariantReason::ByteLimit.into());
        }
        for (native_command, native_response, extended) in [
            (65535, 65536, true),
            (65535, 65536, false),
            (128, 128, true),
            (512, 1024, true),
        ] {
            let native = NativeNfcCapabilities::new(native_command, native_response, extended)
                .map_err(|_| InvariantReason::InvalidSchema)?;
            let plan = NfcExchangePlan::from_carrier(&carrier, native)
                .map_err(|_| InvariantReason::RejectionReason)?;
            let expected_command =
                command
                    .min(native_command)
                    .min(if extended { 65535 } else { 255 });
            let expected_response =
                response
                    .min(native_response)
                    .min(if extended { 65536 } else { 256 });
            if plan.command_data_bytes() != expected_command
                || plan.response_data_bytes() != expected_response
                || plan.extended_length_supported() != extended
            {
                return Err(InvariantReason::ByteLimit.into());
            }
        }
        for (kind, id, reference) in [
            (b"invalid".as_slice(), b"nfc".as_slice(), b"nfc".as_slice()),
            (b"iso.org:18013:nfc", b"invalid", b"nfc"),
            (b"iso.org:18013:nfc", b"nfc", b"invalid"),
        ] {
            if NfcCarrierConfiguration::from_native_record(kind, id, reference, input).is_ok() {
                return Err(InvariantReason::RejectionReason.into());
            }
        }
    }
    Ok(())
}
