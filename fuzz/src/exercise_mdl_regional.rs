// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::exercise_mdl_attributes::rejected;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES, exercise_mdl_attributes};
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_mdl::{
    AamvaDocument, DomesticDrivingPrivileges, EuDrivingPrivileges, EuMdlDocument, MdlDocument,
    ParsedAamvaAttribute, ParsedEuAttribute,
};
const AAMVA_FIELDS: &[&str] = &[
    "domestic_driving_privileges",
    "name_suffix",
    "organ_donor",
    "veteran",
    "family_name_truncation",
    "given_name_truncation",
    "aka_family_name.v2",
    "aka_given_name.v2",
    "aka_suffix",
    "weight_range",
    "race_ethnicity",
    "sex",
    "first_name",
    "middle_names",
    "first_name_truncation",
    "middle_names_truncation",
    "EDL_credential",
    "EDL_credential.v2",
    "DHS_compliance",
    "resident_county",
    "resident_county.v2",
    "hazmat_endorsement_expiration_date",
    "CDL_indicator",
    "CDL_non_domiciled",
    "CDL_non_domiciled.v2",
    "DHS_compliance_text",
    "DHS_temporary_lawful_status",
];
const EU_FIELDS: &[&str] = &["driving_privileges_eu", "administrative_information"];
fn exact(body: &[u8], encoded: &[u8]) -> Result<(), InvariantError> {
    if body != encoded || body.as_ptr() != encoded.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}
/// Exercise qualified regional fields, domestic/EU privileges and actual document views.
/// First byte selects an AAMVA field, then an EU field; the remainder is raw CBOR.
/// The whole input also exercises arrays and response documents under both ISO targets.
/// # Errors
/// Returns fixed byte/source/count or unexpected-provider invariant failures.
pub fn exercise_mdl_regional(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    exercise_mdl_attributes(input)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        if let Some((selector, body)) = input.split_first() {
            let choices = AAMVA_FIELDS
                .len()
                .checked_add(EU_FIELDS.len())
                .ok_or(InvariantReason::ByteLimit)?;
            let selector = usize::from(*selector) % choices;
            if let Some(name) = AAMVA_FIELDS.get(selector) {
                match ParsedAamvaAttribute::parse(name, body, profile) {
                    Ok(value) => exact(body, value.as_encoded())?,
                    Err(error) => rejected(error)?,
                }
            } else {
                let index = selector
                    .checked_sub(AAMVA_FIELDS.len())
                    .ok_or(InvariantReason::ByteLimit)?;
                let name = EU_FIELDS.get(index).ok_or(InvariantReason::InvalidSchema)?;
                match ParsedEuAttribute::parse(name, body, profile) {
                    Ok(value) => exact(body, value.as_encoded())?,
                    Err(error) => rejected(error)?,
                }
            }
        }
        match DomesticDrivingPrivileges::parse(input, profile) {
            Ok(view) => {
                exact(input, view.as_encoded())?;
                let mut count = 0usize;
                for item in view.iter().map_err(|_| InvariantReason::ProviderFailure)? {
                    let item = item.map_err(|_| InvariantReason::ProviderFailure)?;
                    for codes in [item.restrictions(), item.endorsements()]
                        .into_iter()
                        .flatten()
                    {
                        let mut actual = 0usize;
                        for code in codes.iter().map_err(|_| InvariantReason::ProviderFailure)? {
                            code.map_err(|_| InvariantReason::ProviderFailure)?;
                            actual = actual.checked_add(1).ok_or(InvariantReason::ByteLimit)?;
                        }
                        if actual != codes.len() {
                            return Err(InvariantReason::BytePreservation.into());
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
        match EuDrivingPrivileges::parse(input, profile) {
            Ok(view) => {
                exact(input, view.as_encoded())?;
                for item in view.iter().map_err(|_| InvariantReason::ProviderFailure)? {
                    if item
                        .map_err(|_| InvariantReason::ProviderFailure)?
                        .expiry_date()
                        .is_none()
                    {
                        return Err(InvariantReason::InvalidSchema.into());
                    }
                }
            }
            Err(error) => rejected(error)?,
        }
        if let Ok(root) = UnverifiedDeviceResponse::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile)
            && let Some(documents) = root
                .documents()
                .map_err(|_| InvariantReason::ProviderFailure)?
        {
            for doc in documents {
                let doc = doc.map_err(|_| InvariantReason::ProviderFailure)?;
                match MdlDocument::parse(&doc) {
                    Ok(mdl) => {
                        match AamvaDocument::parse(&mdl) {
                            Ok(view) => {
                                if !core::ptr::eq(view.mdl(), &mdl) {
                                    return Err(InvariantReason::BytePreservation.into());
                                }
                            }
                            Err(error) => rejected(error)?,
                        }
                        match EuMdlDocument::parse(&mdl) {
                            Ok(view) => {
                                if !core::ptr::eq(view.mdl(), &mdl) {
                                    return Err(InvariantReason::BytePreservation.into());
                                }
                            }
                            Err(error) => rejected(error)?,
                        }
                    }
                    Err(error) => rejected(error)?,
                }
            }
        }
    }
    Ok(())
}
