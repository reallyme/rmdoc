// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DocumentType, ErrorReason, IsoEncodingProfile, MsoErrorReason, ReaderError, Tag24ErrorReason,
    UnverifiedMso, UnverifiedMsoStatus, UnverifiedMsoValidityInfo, VersionErrorReason,
    WireErrorReason, match_mso_document_context,
};

fn rejected(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract)
        | ErrorReason::Tag24(Tag24ErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::Tag24(_)
        | ErrorReason::Mso(_)
        | ErrorReason::ValueDigests(_)
        | ErrorReason::DeviceKeyInfo(_)
        | ErrorReason::KeyAuthorization(_)
        | ErrorReason::Version(_)
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}
fn validity(view: &UnverifiedMsoValidityInfo<'_>, input: &[u8]) -> Result<(), InvariantError> {
    check_original_span(input, view.as_encoded())?;
    for date in [
        Some(view.signed()),
        Some(view.valid_from()),
        Some(view.valid_until()),
        view.expected_update(),
    ]
    .into_iter()
    .flatten()
    {
        check_original_span(input, date.as_encoded())?;
        check_original_span(input, date.unvalidated_text().as_bytes())?;
    }
    Ok(())
}
fn checked_mso(view: &UnverifiedMso<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    for span in [
        view.as_payload(),
        view.version().as_str().as_bytes(),
        view.document_type().as_str().as_bytes(),
        view.value_digests().as_encoded(),
        view.device_key_info().as_encoded(),
    ] {
        check_original_span(input, span)?;
    }
    if let Some(status) = view.unverified_status_cbor() {
        check_original_span(input, status)?;
    }
    if let Some(status) = view.unverified_status() {
        checked_status(status, input)?;
    }
    validity(view.validity_info(), input)?;
    let expected = DocumentType::new(view.document_type().as_str())
        .map_err(|_| InvariantReason::ProviderFailure)?;
    match match_mso_document_context(view, &expected, view.version()) {
        Ok(context) => {
            if !core::ptr::eq(context.mso(), view)
                || !core::ptr::eq(context.expected_document_type(), &expected)
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            let other = if expected.as_str() == "different" {
                "different2"
            } else {
                "different"
            };
            let other = DocumentType::new(other).map_err(|_| InvariantReason::ProviderFailure)?;
            if match_mso_document_context(view, &other, view.version())
                .err()
                .map(ReaderError::reason)
                != Some(ErrorReason::Mso(MsoErrorReason::DocumentTypeMismatch))
            {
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

fn checked_status(view: &UnverifiedMsoStatus<'_>, input: &[u8]) -> Result<(), InvariantError> {
    check_original_span(input, view.as_encoded())?;
    if let Some(reference) = view.identifier_list() {
        for span in [
            reference.as_encoded(),
            reference.identifier(),
            reference.unvalidated_uri().as_bytes(),
        ] {
            check_original_span(input, span)?;
        }
        if let Some(certificate) = reference.unverified_certificate() {
            check_original_span(input, certificate)?;
        }
    }
    if let Some(reference) = view.status_list() {
        for span in [
            reference.as_encoded(),
            reference.unvalidated_uri().as_bytes(),
        ] {
            check_original_span(input, span)?;
        }
        if let Some(certificate) = reference.unverified_certificate() {
            check_original_span(input, certificate)?;
        }
    }
    Ok(())
}

/// Exercise exact unverified MSO/validity wire components under both ISO profiles.
///
/// Date text and status evidence stay unverified. Context matching neither
/// authenticates an MSO nor creates a clock/certificate validity decision.
///
/// # Errors
/// Returns fixed original-input, context, resource or rejection-domain failures.
pub fn exercise_mso(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    match UnverifiedMsoStatus::parse::<MAX_FUZZ_INPUT_BYTES>(input) {
        Ok(status) => checked_status(&status, input)?,
        Err(error) => rejected(error)?,
    }
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        match UnverifiedMso::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(view) => checked_mso(&view, input)?,
            Err(error) => rejected(error)?,
        }
        match UnverifiedMsoValidityInfo::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(view) => validity(&view, input)?,
            Err(error) => rejected(error)?,
        }
    }
    Ok(())
}
