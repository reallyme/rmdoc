// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DeviceAuthenticationErrorReason, ErrorReason, IsoEncodingProfile, ProximityHandoverMethod,
    Tag24Bytes, UnverifiedDeviceResponse, UnverifiedProximityTranscript,
    encode_proximity_device_authentication, validate_iso_value,
};

/// Exercise exact payload construction from a response and caller-selected transcript.
/// Input is method byte, big-endian u16 response length, response, raw transcript.
/// All bytes are borrowed; constructed authentication bytes have protected ownership.
/// # Errors
/// Returns fixed exact-byte, parent-association or unexpected-provider invariants.
pub fn exercise_device_authentication(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let Some((prefix, body)) = input.split_at_checked(3) else {
        return Ok(());
    };
    let [method, high, low] = prefix else {
        return Err(InvariantReason::InvalidSchema.into());
    };
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    let Some((response, raw)) = body.split_at_checked(length) else {
        return Ok(());
    };
    let method = match method % 3 {
        0 => ProximityHandoverMethod::Qr,
        1 => ProximityHandoverMethod::NfcStatic,
        _ => ProximityHandoverMethod::NfcNegotiated,
    };
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let Ok(root) = UnverifiedDeviceResponse::parse::<4096>(response, profile) else {
            continue;
        };
        let Ok(transcript) = UnverifiedProximityTranscript::parse::<4096>(raw, method, profile)
        else {
            continue;
        };
        let Some(documents) = root
            .documents()
            .map_err(|_| InvariantReason::ProviderFailure)?
        else {
            continue;
        };
        for document in documents {
            let document = document.map_err(|_| InvariantReason::ProviderFailure)?;
            let output = encode_proximity_device_authentication::<4096>(&document, &transcript)
                .map_err(|_| InvariantReason::ProviderFailure)?;
            if !core::ptr::eq(output.document(), &document)
                || !core::ptr::eq(output.transcript(), &transcript)
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            let wrapper = Tag24Bytes::parse::<4096>(output.as_encoded())
                .map_err(|_| InvariantReason::ProviderFailure)?;
            wrapper
                .require_preferred_headers()
                .map_err(|_| InvariantReason::BytePreservation)?;
            let model = validate_iso_value::<4096>(wrapper.as_payload(), profile)
                .map_err(|_| InvariantReason::ProviderFailure)?;
            let mut fields = model
                .children()
                .map_err(|_| InvariantReason::ProviderFailure)?;
            let label = fields
                .next()
                .ok_or(InvariantReason::InvalidSchema)?
                .map_err(|_| InvariantReason::ProviderFailure)?;
            let session = fields
                .next()
                .ok_or(InvariantReason::InvalidSchema)?
                .map_err(|_| InvariantReason::ProviderFailure)?;
            let doc_type = fields
                .next()
                .ok_or(InvariantReason::InvalidSchema)?
                .map_err(|_| InvariantReason::ProviderFailure)?;
            let namespaces = fields
                .next()
                .ok_or(InvariantReason::InvalidSchema)?
                .map_err(|_| InvariantReason::ProviderFailure)?;
            if fields.next().is_some()
                || label.frame().as_text().ok() != Some("DeviceAuthentication")
                || session.frame().received_bytes() != raw
                || doc_type.frame().as_text().ok() != Some(document.document_type().as_str())
                || namespaces.frame().received_bytes()
                    != document.device_signed().namespaces().as_encoded()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            if encode_proximity_device_authentication::<1>(&document, &transcript)
                .err()
                .map(|error| error.reason())
                != Some(ErrorReason::DeviceAuthentication(
                    DeviceAuthenticationErrorReason::OutputTooLarge,
                ))
            {
                return Err(InvariantReason::ByteLimit.into());
            }
            let other = match profile {
                IsoEncodingProfile::Iso2021 => IsoEncodingProfile::Edition2Draft,
                IsoEncodingProfile::Edition2Draft => IsoEncodingProfile::Iso2021,
            };
            if let Ok(other_transcript) =
                UnverifiedProximityTranscript::parse::<4096>(raw, method, other)
                && encode_proximity_device_authentication::<4096>(&document, &other_transcript)
                    .err()
                    .map(|error| error.reason())
                    != Some(ErrorReason::DeviceAuthentication(
                        DeviceAuthenticationErrorReason::ProfileMismatch,
                    ))
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
    }
    Ok(())
}
