// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, ReaderError, ResponseStatus, Tag24ErrorReason,
    UnverifiedDeviceResponse, VersionErrorReason, WireErrorReason, match_response_versions,
};
fn rejected(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract)
        | ErrorReason::Tag24(Tag24ErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::Tag24(_)
        | ErrorReason::ResponseWire(_)
        | ErrorReason::ResponseErrors(_)
        | ErrorReason::IssuerNamespaces(_)
        | ErrorReason::IssuerItem(_)
        | ErrorReason::DeviceNamespaces(_)
        | ErrorReason::Version(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}
fn checked(view: &UnverifiedDeviceResponse<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    check_original_span(input, view.version().as_str().as_bytes())?;
    if let Some(errors) = view.document_errors() {
        check_original_span(input, errors.as_encoded())?;
    }
    let mut count = 0_usize;
    if let Some(documents) = view
        .documents()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        if view.status() != ResponseStatus::NormalProcessing {
            return Err(InvariantReason::BytePreservation.into());
        }
        for doc in documents {
            let doc = doc.map_err(|_| InvariantReason::ProviderFailure)?;
            if !core::ptr::eq(doc.response(), view) || doc.position() != count {
                return Err(InvariantReason::BytePreservation.into());
            }
            for span in [
                doc.as_encoded(),
                doc.document_type().as_str().as_bytes(),
                doc.issuer_signed().as_encoded(),
                doc.issuer_signed().unverified_issuer_auth_cbor(),
                doc.device_signed().as_encoded(),
                doc.device_signed().namespaces().as_encoded(),
                doc.device_signed().authentication().as_encoded(),
                doc.device_signed().authentication().unverified_cose_array(),
            ] {
                check_original_span(input, span)?;
            }
            if let Some(ns) = doc.issuer_signed().namespaces() {
                check_original_span(input, ns.as_encoded())?;
            }
            if let Some(errors) = doc.errors() {
                check_original_span(input, errors.as_encoded())?;
            }
            let found = view
                .document_at(count)
                .map_err(|_| InvariantReason::ProviderFailure)?
                .ok_or(InvariantReason::BytePreservation)?;
            if found.as_encoded().as_ptr() != doc.as_encoded().as_ptr() {
                return Err(InvariantReason::BytePreservation.into());
            }
            count = count.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
        }
    }
    if count != view.document_count()
        || view
            .document_at(count)
            .map_err(|_| InvariantReason::ProviderFailure)?
            .is_some()
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    match match_response_versions(view, view.version(), view.version()) {
        Ok(context) => {
            if !core::ptr::eq(context.response(), view) {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
        Err(error)
            if error.reason() == ErrorReason::Version(VersionErrorReason::UnsupportedMajor)
                && view.version().ensure_supported_major().is_err() => {}
        Err(_) => return Err(InvariantReason::ProviderFailure.into()),
    }
    Ok(())
}
/// Exercise raw response envelopes, actual-parent document views and context checks.
///
/// COSE internals and authentication remain unverified. Unsupported alternate
/// draft carriers cannot be silently consumed as an empty plain response.
///
/// # Errors
/// Returns fixed exact-span, parent/count/context or rejection-domain failures.
pub fn exercise_device_response(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        match UnverifiedDeviceResponse::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(view) => checked(&view, input)?,
            Err(error) => rejected(error)?,
        }
    }
    Ok(())
}
