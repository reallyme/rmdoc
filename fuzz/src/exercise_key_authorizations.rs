// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DeviceNameSpacesBytes, ElementIdentifier, ErrorReason, IsoEncodingProfile,
    KeyAuthorizationErrorReason, KeyAuthorizations, Namespace, ReaderError, Tag24ErrorReason,
    WireErrorReason, match_device_key_authorizations,
};

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

fn check_error(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract)
        | ErrorReason::Tag24(Tag24ErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::Tag24(_)
        | ErrorReason::KeyAuthorization(_)
        | ErrorReason::DeviceNamespaces(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::LengthOverflow
        | ErrorReason::AllocationFailed
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}

fn check_policy(view: &KeyAuthorizations<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    for bytes in [view.name_spaces_cbor(), view.data_elements_cbor()]
        .into_iter()
        .flatten()
    {
        check_original_span(input, bytes)?;
    }
    Ok(())
}

fn check_coverage<'a>(
    policy: Option<&'a KeyAuthorizations<'a>>,
    device: &'a DeviceNameSpacesBytes<'a>,
) -> Result<(), InvariantError> {
    let mut expected = true;
    for namespace in device
        .namespaces()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        let namespace = namespace.map_err(|_| InvariantReason::ProviderFailure)?;
        let ns = Namespace::new(namespace.name().as_str())
            .map_err(|_| InvariantReason::ProviderFailure)?;
        for element in namespace
            .elements()
            .map_err(|_| InvariantReason::ProviderFailure)?
        {
            let element = element.map_err(|_| InvariantReason::ProviderFailure)?;
            let key = ElementIdentifier::new(element.identifier().as_str())
                .map_err(|_| InvariantReason::ProviderFailure)?;
            let allowed = match policy {
                Some(p) => p
                    .scope_for(&ns, &key)
                    .map_err(|_| InvariantReason::ProviderFailure)?
                    .is_some(),
                None => false,
            };
            expected &= allowed;
        }
    }
    match match_device_key_authorizations(policy, device) {
        Ok(matched) => {
            if !expected
                || !core::ptr::eq(matched.device_namespaces(), device)
                || matched.matched_element_count() != device.element_count()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            match (policy, matched.policy()) {
                (Some(a), Some(b)) if core::ptr::eq(a, b) => {}
                (None, None) => {}
                _ => return Err(InvariantReason::BytePreservation.into()),
            }
        }
        Err(error) => {
            let reason = if policy.is_none() {
                KeyAuthorizationErrorReason::MissingAuthorizations
            } else {
                KeyAuthorizationErrorReason::ElementNotAuthorized
            };
            if expected || error.reason() != ErrorReason::KeyAuthorization(reason) {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
    }
    Ok(())
}

fn check_raw(input: &[u8]) -> Result<(), InvariantError> {
    let legacy =
        KeyAuthorizations::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Iso2021);
    let draft =
        KeyAuthorizations::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Edition2Draft);
    for (result, profile) in [
        (&legacy, IsoEncodingProfile::Iso2021),
        (&draft, IsoEncodingProfile::Edition2Draft),
    ] {
        match result {
            Ok(view) => {
                check_policy(view, input)?;
                for bytes in [
                    b"\xd8\x18\x41\xa0".as_slice(),
                    b"\xd8\x18\x47\xa1\x61a\xa1\x61x\xf6".as_slice(),
                    b"\xd8\x18\x47\xa1\x61b\xa1\x61x\xf6".as_slice(),
                ] {
                    let device =
                        DeviceNameSpacesBytes::parse::<MAX_FUZZ_INPUT_BYTES>(bytes, profile)
                            .map_err(|_| InvariantReason::ProviderFailure)?;
                    check_coverage(Some(view), &device)?;
                }
            }
            Err(error) => check_error(*error)?,
        }
    }
    if legacy.is_ok() && draft.is_err() {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    if draft.is_ok()
        && legacy.as_ref().err().is_some_and(|e| {
            e.reason()
                != ErrorReason::KeyAuthorization(KeyAuthorizationErrorReason::UnexpectedField)
        })
    {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    Ok(())
}

fn check_pair(input: &[u8]) -> Result<(), InvariantError> {
    let Some(header) = input.get(..2) else {
        return Ok(());
    };
    let header: [u8; 2] = header
        .try_into()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let end = 2_usize
        .checked_add(usize::from(u16::from_be_bytes(header)))
        .ok_or(InvariantReason::InvalidSchema)?;
    let (Some(policy_bytes), Some(device_bytes)) = (input.get(2..end), input.get(end..)) else {
        return Ok(());
    };
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let policy = if policy_bytes.is_empty() {
            None
        } else {
            match KeyAuthorizations::parse::<MAX_FUZZ_INPUT_BYTES>(policy_bytes, profile) {
                Ok(view) => {
                    check_policy(&view, policy_bytes)?;
                    Some(view)
                }
                Err(error) => {
                    check_error(error)?;
                    continue;
                }
            }
        };
        match DeviceNameSpacesBytes::parse::<MAX_FUZZ_INPUT_BYTES>(device_bytes, profile) {
            Ok(device) => check_coverage(policy.as_ref(), &device)?,
            Err(error) => check_error(error)?,
        }
    }
    Ok(())
}

/// Exercise raw policy plus a synthetic length-delimited policy/device pair.
///
/// The two-byte big-endian policy length is a test schema, not an ISO wire format.
/// Zero length denotes absent policy. The oracle checks exact spans, profile RFU
/// relationships and that batch comparison matches qualified permission lookups.
///
/// # Errors
/// Returns fixed preservation, coverage, profile or rejection-domain failures.
pub fn exercise_key_authorizations(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    check_raw(input)?;
    check_pair(input)
}
