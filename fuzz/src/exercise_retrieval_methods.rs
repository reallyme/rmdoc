// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DeviceRetrievalMethods, ErrorReason, IsoEncodingProfile, ReaderError, RetrievalOptions,
    WireErrorReason,
};

fn rejected(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::Retrieval(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}
fn checked(view: &DeviceRetrievalMethods<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    let mut count = 0_usize;
    for method in view
        .methods()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        let method = method.map_err(|_| InvariantReason::ProviderFailure)?;
        if !core::ptr::eq(method.collection(), view) || method.position() != count {
            return Err(InvariantReason::BytePreservation.into());
        }
        check_original_span(input, method.as_encoded())?;
        check_original_span(input, method.options_cbor())?;
        match method.options() {
            RetrievalOptions::Nfc(options) => {
                if options.as_encoded().as_ptr() != method.options_cbor().as_ptr() {
                    return Err(InvariantReason::BytePreservation.into());
                }
                if !(255..=65535).contains(&options.max_command_data_bytes())
                    || !(256..=65536).contains(&options.max_response_data_bytes())
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
            }
            RetrievalOptions::Ble(options) => {
                if options.as_encoded().as_ptr() != method.options_cbor().as_ptr()
                    || options.supports_mdoc_central_client()
                        != options.central_client_uuid().is_some()
                    || options.supports_mdoc_peripheral_server()
                        != options.peripheral_server_uuid().is_some()
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
                for uuid in [
                    options.peripheral_server_uuid(),
                    options.central_client_uuid(),
                ]
                .into_iter()
                .flatten()
                {
                    check_original_span(input, uuid)?;
                }
                if let Some(address) = options.device_address_data() {
                    check_original_span(input, address)?;
                }
            }
            RetrievalOptions::Unsupported(_) => {}
        }
        count = count.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
    }
    if count != view.method_count() {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}
/// Exercise exact retrieval methods/options under both pinned encoding targets.
/// Unsupported methods retain their original spans without becoming transports.
///
/// # Errors
/// Returns fixed parent/count/span, NFC-limit or rejection-domain invariant reasons.
pub fn exercise_retrieval_methods(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        match DeviceRetrievalMethods::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(view) => checked(&view, input)?,
            Err(error) => rejected(error)?,
        }
    }
    Ok(())
}
