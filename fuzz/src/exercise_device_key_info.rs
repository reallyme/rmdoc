// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, KeyInfo, ReaderError, UnverifiedDeviceKeyInfo, WireErrorReason,
};

fn rejected(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::DeviceKeyInfo(_)
        | ErrorReason::KeyAuthorization(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}
fn check_metadata(view: &KeyInfo<'_>, input: &[u8]) -> Result<(), InvariantError> {
    check_original_span(input, view.as_encoded())?;
    let mut count = 0_usize;
    for entry in view
        .entries()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        let entry = entry.map_err(|_| InvariantReason::ProviderFailure)?;
        check_original_span(input, entry.label_cbor())?;
        check_original_span(input, entry.value_cbor())?;
        count = count.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
    }
    if count != view.entry_count() {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}

/// Exercise raw unverified DeviceKeyInfo containers and standalone key metadata.
///
/// The key remains opaque; no agreement, signature or public-key acceptance is
/// inferred. General CBOR scanning stays in the published shared codec.
///
/// # Errors
/// Returns fixed original-span, local-limit or rejection-domain failures.
pub fn exercise_device_key_info(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        match UnverifiedDeviceKeyInfo::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(info) => {
                if info.as_encoded() != input
                    || info.as_encoded().as_ptr() != input.as_ptr()
                    || info.encoding_profile() != profile
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
                check_original_span(input, info.unverified_device_key_cbor())?;
                if let Some(policy) = info.key_authorizations() {
                    check_original_span(input, policy.as_encoded())?;
                }
                if let Some(metadata) = info.key_info() {
                    check_metadata(metadata, input)?;
                }
            }
            Err(error) => rejected(error)?,
        }
    }
    let old = KeyInfo::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Iso2021);
    let draft = KeyInfo::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Edition2Draft);
    if draft.is_ok() && old.is_err() {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    for result in [old, draft] {
        match result {
            Ok(metadata) => check_metadata(&metadata, input)?,
            Err(error) => rejected(error)?,
        }
    }
    Ok(())
}
