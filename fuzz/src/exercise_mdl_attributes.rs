// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES, exercise_device_response};
use mdoc_core::{ErrorReason, IsoEncodingProfile, UnverifiedDeviceResponse, WireErrorReason};
use mdoc_mdl::{
    DrivingPrivileges, IsoAttributeValue, MdlDocument, MdlError, MdlErrorReason, ParsedIsoAttribute,
};

const FIELDS: &[&str] = &[
    "family_name",
    "given_name",
    "birth_date",
    "issue_date",
    "expiry_date",
    "issuing_country",
    "issuing_authority",
    "document_number",
    "portrait",
    "driving_privileges",
    "un_distinguishing_sign",
    "administrative_number",
    "sex",
    "height",
    "weight",
    "eye_colour",
    "hair_colour",
    "birth_place",
    "resident_address",
    "portrait_capture_date",
    "age_in_years",
    "age_birth_year",
    "issuing_jurisdiction",
    "nationality",
    "resident_city",
    "resident_state",
    "resident_postal_code",
    "resident_country",
    "family_name_national_character",
    "given_name_national_character",
    "signature_usual_mark",
    "age_over_18",
    "biometric_template_face",
];
pub(crate) fn rejected(error: MdlError) -> Result<(), InvariantError> {
    match error.reason() {
        MdlErrorReason::ProviderContract | MdlErrorReason::LengthOverflow => {
            Err(InvariantReason::ProviderFailure.into())
        }
        MdlErrorReason::Wire(error)
            if matches!(
                error.reason(),
                ErrorReason::Wire(WireErrorReason::ProviderContract)
            ) =>
        {
            Err(InvariantReason::ProviderFailure.into())
        }
        _ => Ok(()),
    }
}
/// Exercise typed mDL values and actual response association under both ISO targets.
/// Input's first byte selects an attribute; remaining bytes are raw encoded value.
/// Whole input also exercises privilege arrays and received mDL documents.
/// # Errors
/// Returns fixed exact-byte, parent-association or unexpected-provider failures.
pub fn exercise_mdl_attributes(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    exercise_device_response(input)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        if let Some((selector, body)) = input.split_first() {
            let name = FIELDS
                .get(usize::from(*selector) % FIELDS.len())
                .ok_or(InvariantReason::InvalidSchema)?;
            match ParsedIsoAttribute::parse(name, body, profile) {
                Ok(attribute) => {
                    if attribute.as_encoded() != body
                        || attribute.as_encoded().as_ptr() != body.as_ptr()
                    {
                        return Err(InvariantReason::BytePreservation.into());
                    }
                    match attribute.value() {
                        IsoAttributeValue::Unsigned(value) => {
                            value
                                .value()
                                .map_err(|_| InvariantReason::ProviderFailure)?;
                        }
                        IsoAttributeValue::Flag(value) => {
                            value
                                .value()
                                .map_err(|_| InvariantReason::ProviderFailure)?;
                        }
                        IsoAttributeValue::Date(value) => {
                            if let Err(error) = value.unix_seconds() {
                                rejected(error)?;
                            }
                        }
                        _ => {}
                    }
                }
                Err(error) => rejected(error)?,
            }
        }
        match DrivingPrivileges::parse(input, profile) {
            Ok(view) => {
                let mut count = 0_usize;
                for item in view.iter().map_err(|_| InvariantReason::ProviderFailure)? {
                    let item = item.map_err(|_| InvariantReason::ProviderFailure)?;
                    if let Some(codes) = item.codes() {
                        for code in codes.iter().map_err(|_| InvariantReason::ProviderFailure)? {
                            code.map_err(|_| InvariantReason::ProviderFailure)?;
                        }
                    }
                    count = count.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
                }
                if count != view.len() {
                    return Err(InvariantReason::BytePreservation.into());
                }
            }
            Err(error) => rejected(error)?,
        }
        if let Ok(response) =
            UnverifiedDeviceResponse::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile)
            && let Some(documents) = response
                .documents()
                .map_err(|_| InvariantReason::ProviderFailure)?
        {
            for doc in documents {
                let doc = doc.map_err(|_| InvariantReason::ProviderFailure)?;
                match MdlDocument::parse(&doc) {
                    Ok(view) => {
                        if !core::ptr::eq(view.document(), &doc) {
                            return Err(InvariantReason::BytePreservation.into());
                        }
                    }
                    Err(error) => rejected(error)?,
                }
            }
        }
    }
    Ok(())
}
