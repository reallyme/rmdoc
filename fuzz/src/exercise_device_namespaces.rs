// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DeviceNameSpacesBytes, ElementIdentifier, ErrorReason, IsoEncodingProfile, Namespace,
    ReaderError, Tag24ErrorReason, WireErrorReason,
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
        | ErrorReason::DeviceNamespaces(_)
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong
        | ErrorReason::InputTooLarge
        | ErrorReason::LengthOverflow
        | ErrorReason::AllocationFailed => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}

fn check_view(view: &DeviceNameSpacesBytes<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    check_original_span(input, view.as_payload())?;
    let mut names = Vec::new();
    let mut total = 0_usize;
    for namespace in view
        .namespaces()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        let namespace = namespace.map_err(|_| InvariantReason::ProviderFailure)?;
        let name = namespace.name().as_str();
        if names.contains(&name) {
            return Err(InvariantReason::BytePreservation.into());
        }
        names.push(name);
        check_original_span(input, name.as_bytes())?;
        check_original_span(input, namespace.as_encoded_elements())?;
        let key = Namespace::new(name).map_err(|_| InvariantReason::ProviderFailure)?;
        let found = view
            .find_namespace(&key)
            .map_err(|_| InvariantReason::ProviderFailure)?
            .ok_or(InvariantReason::BytePreservation)?;
        if found.as_encoded_elements().as_ptr() != namespace.as_encoded_elements().as_ptr() {
            return Err(InvariantReason::BytePreservation.into());
        }
        let mut identifiers = Vec::new();
        for element in namespace
            .elements()
            .map_err(|_| InvariantReason::ProviderFailure)?
        {
            let element = element.map_err(|_| InvariantReason::ProviderFailure)?;
            let identifier = element.identifier().as_str();
            if identifiers.contains(&identifier) {
                return Err(InvariantReason::BytePreservation.into());
            }
            identifiers.push(identifier);
            check_original_span(input, identifier.as_bytes())?;
            check_original_span(input, element.value_cbor())?;
            let key =
                ElementIdentifier::new(identifier).map_err(|_| InvariantReason::ProviderFailure)?;
            let found = namespace
                .find_element(&key)
                .map_err(|_| InvariantReason::ProviderFailure)?
                .ok_or(InvariantReason::BytePreservation)?;
            if found.value_cbor() != element.value_cbor()
                || found.value_cbor().as_ptr() != element.value_cbor().as_ptr()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            total = total
                .checked_add(1)
                .ok_or(InvariantReason::BytePreservation)?;
        }
        if identifiers.is_empty() || identifiers.len() != namespace.element_count() {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    if names.len() != view.namespace_count()
        || total != view.element_count()
        || (names.is_empty() && view.as_payload() != [0xa0])
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}

/// Exercise exact device namespace components, qualified lookup and encoding targets.
///
/// The shared codec supplies CBOR parsing. This oracle checks original spans,
/// empty-versus-present structure and that stricter draft widths never silently
/// replace 2021 acceptance. No device signature, MAC or key authorization is proven.
///
/// # Errors
/// Returns fixed preservation, shape, lookup or rejection-domain invariant failures.
pub fn exercise_device_namespaces(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let legacy =
        DeviceNameSpacesBytes::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Iso2021);
    let draft = DeviceNameSpacesBytes::parse::<MAX_FUZZ_INPUT_BYTES>(
        input,
        IsoEncodingProfile::Edition2Draft,
    );
    for result in [&legacy, &draft] {
        match result {
            Ok(view) => check_view(view, input)?,
            Err(error) => check_error(*error)?,
        }
    }
    if draft.is_ok() && legacy.is_err() {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    if legacy.is_ok()
        && draft
            .as_ref()
            .err()
            .is_some_and(|e| e.reason() != ErrorReason::Wire(WireErrorReason::EncodingRule))
    {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    Ok(())
}
