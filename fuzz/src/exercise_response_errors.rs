// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DataHandlingErrorCode, DataHandlingErrorKind, DocumentErrors, ElementErrors, ElementIdentifier,
    ErrorReason, IsoEncodingProfile, Namespace, ReaderError, WireErrorReason,
};

fn rejected(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::ResponseErrors(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}
fn code(code: &DataHandlingErrorCode<'_>, input: &[u8]) -> Result<(), InvariantError> {
    check_original_span(input, code.as_encoded())?;
    if (code.kind() == DataHandlingErrorKind::NotReturned && code.cbor_argument() != 0)
        || (code.kind() == DataHandlingErrorKind::Reserved && code.cbor_argument() == 0)
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}
fn documents(view: &DocumentErrors<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    let mut count = 0_usize;
    for entry in view
        .entries()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        let entry = entry.map_err(|_| InvariantReason::ProviderFailure)?;
        check_original_span(input, entry.as_encoded())?;
        check_original_span(input, entry.document_type().as_str().as_bytes())?;
        code(entry.code(), input)?;
        count = count.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
    }
    if count != view.entry_count() {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}
fn elements(view: &ElementErrors<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    let mut namespaces = 0_usize;
    let mut total = 0_usize;
    for namespace in view
        .namespaces()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        let namespace = namespace.map_err(|_| InvariantReason::ProviderFailure)?;
        check_original_span(input, namespace.name().as_str().as_bytes())?;
        check_original_span(input, namespace.as_encoded_errors())?;
        let name = Namespace::new(namespace.name().as_str())
            .map_err(|_| InvariantReason::ProviderFailure)?;
        let mut count = 0_usize;
        for entry in namespace
            .entries()
            .map_err(|_| InvariantReason::ProviderFailure)?
        {
            let entry = entry.map_err(|_| InvariantReason::ProviderFailure)?;
            check_original_span(input, entry.identifier().as_str().as_bytes())?;
            code(entry.code(), input)?;
            let id = ElementIdentifier::new(entry.identifier().as_str())
                .map_err(|_| InvariantReason::ProviderFailure)?;
            let found = view
                .find_error(&name, &id)
                .map_err(|_| InvariantReason::ProviderFailure)?
                .ok_or(InvariantReason::BytePreservation)?;
            if found.as_encoded().as_ptr() != entry.code().as_encoded().as_ptr()
                || found.kind() != entry.code().kind()
                || found.cbor_argument() != entry.code().cbor_argument()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            count = count.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
        }
        if count != namespace.entry_count() {
            return Err(InvariantReason::BytePreservation.into());
        }
        total = total.checked_add(count).ok_or(InvariantReason::ByteLimit)?;
        namespaces = namespaces
            .checked_add(1)
            .ok_or(InvariantReason::ByteLimit)?;
    }
    if total != view.entry_count() || namespaces != view.namespace_count() {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}

/// Exercise raw document/element error collections and protected integer codes.
///
/// These closed schemas use integer/text/array/map types, so both ISO encoding
/// targets have the same acceptance set. Peer reports never prove verification.
///
/// # Errors
/// Returns fixed span, qualified-lookup, count/profile or rejection failures.
pub fn exercise_response_errors(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let old = DocumentErrors::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Iso2021);
    let draft =
        DocumentErrors::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Edition2Draft);
    if old.is_ok() != draft.is_ok() {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    for result in [old, draft] {
        match result {
            Ok(view) => documents(&view, input)?,
            Err(error) => rejected(error)?,
        }
    }
    let old = ElementErrors::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Iso2021);
    let draft =
        ElementErrors::parse::<MAX_FUZZ_INPUT_BYTES>(input, IsoEncodingProfile::Edition2Draft);
    if old.is_ok() != draft.is_ok() {
        return Err(InvariantReason::CanonicalEncoding.into());
    }
    for result in [old, draft] {
        match result {
            Ok(view) => elements(&view, input)?,
            Err(error) => rejected(error)?,
        }
    }
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        match DataHandlingErrorCode::parse::<9>(input, profile) {
            Ok(view) => code(&view, input)?,
            Err(error) => rejected(error)?,
        }
    }
    Ok(())
}
