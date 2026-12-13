// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MdlError, MdlErrorReason};

/// Known ISO mDL attribute identity, separate from the value or disclosure status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum IsoAttribute {
    /// ISO `family_name` attribute.
    FamilyName,
    /// ISO `given_name` attribute.
    GivenName,
    /// ISO `birth_date` attribute.
    BirthDate,
    /// ISO `issue_date` attribute.
    IssueDate,
    /// ISO `expiry_date` attribute.
    ExpiryDate,
    /// ISO `issuing_country` attribute.
    IssuingCountry,
    /// ISO `issuing_authority` attribute.
    IssuingAuthority,
    /// ISO `document_number` attribute.
    DocumentNumber,
    /// ISO `portrait` attribute.
    Portrait,
    /// ISO `driving_privileges` attribute.
    DrivingPrivileges,
    /// ISO `un_distinguishing_sign` attribute.
    UnDistinguishingSign,
    /// ISO `administrative_number` attribute.
    AdministrativeNumber,
    /// ISO `sex` attribute.
    Sex,
    /// ISO `height` attribute.
    Height,
    /// ISO `weight` attribute.
    Weight,
    /// ISO `eye_colour` attribute.
    EyeColour,
    /// ISO `hair_colour` attribute.
    HairColour,
    /// ISO `birth_place` attribute.
    BirthPlace,
    /// ISO `resident_address` attribute.
    ResidentAddress,
    /// ISO `portrait_capture_date` attribute.
    PortraitCaptureDate,
    /// ISO `age_in_years` attribute.
    AgeInYears,
    /// ISO `age_birth_year` attribute.
    AgeBirthYear,
    /// ISO `issuing_jurisdiction` attribute.
    IssuingJurisdiction,
    /// ISO `nationality` attribute.
    Nationality,
    /// ISO `resident_city` attribute.
    ResidentCity,
    /// ISO `resident_state` attribute.
    ResidentState,
    /// ISO `resident_postal_code` attribute.
    ResidentPostalCode,
    /// ISO `resident_country` attribute.
    ResidentCountry,
    /// ISO `family_name_national_character` attribute.
    FamilyNameNationalCharacter,
    /// ISO `given_name_national_character` attribute.
    GivenNameNationalCharacter,
    /// ISO `signature_usual_mark` attribute.
    SignatureUsualMark,
    /// Boolean age threshold from 00 through 99; parser enforces the wire spelling.
    AgeOver(u8),
    /// Known biometric-template identifier family; suffix stays in the received view.
    BiometricTemplate,
}
impl IsoAttribute {
    /// Classify an exact ISO namespace identifier without allocating or normalizing.
    /// Unknown extensions remain unknown; malformed reserved age names are rejected.
    /// # Errors
    /// Returns a fixed age-threshold reason for an invalid reserved spelling.
    pub fn from_identifier(identifier: &str) -> Result<Option<Self>, MdlError> {
        let known = match identifier {
            "family_name" => Self::FamilyName,
            "given_name" => Self::GivenName,
            "birth_date" => Self::BirthDate,
            "issue_date" => Self::IssueDate,
            "expiry_date" => Self::ExpiryDate,
            "issuing_country" => Self::IssuingCountry,
            "issuing_authority" => Self::IssuingAuthority,
            "document_number" => Self::DocumentNumber,
            "portrait" => Self::Portrait,
            "driving_privileges" => Self::DrivingPrivileges,
            "un_distinguishing_sign" => Self::UnDistinguishingSign,
            "administrative_number" => Self::AdministrativeNumber,
            "sex" => Self::Sex,
            "height" => Self::Height,
            "weight" => Self::Weight,
            "eye_colour" => Self::EyeColour,
            "hair_colour" => Self::HairColour,
            "birth_place" => Self::BirthPlace,
            "resident_address" => Self::ResidentAddress,
            "portrait_capture_date" => Self::PortraitCaptureDate,
            "age_in_years" => Self::AgeInYears,
            "age_birth_year" => Self::AgeBirthYear,
            "issuing_jurisdiction" => Self::IssuingJurisdiction,
            "nationality" => Self::Nationality,
            "resident_city" => Self::ResidentCity,
            "resident_state" => Self::ResidentState,
            "resident_postal_code" => Self::ResidentPostalCode,
            "resident_country" => Self::ResidentCountry,
            "family_name_national_character" => Self::FamilyNameNationalCharacter,
            "given_name_national_character" => Self::GivenNameNationalCharacter,
            "signature_usual_mark" => Self::SignatureUsualMark,
            _ if identifier.starts_with("age_over_") => {
                let tail = identifier
                    .strip_prefix("age_over_")
                    .ok_or(MdlErrorReason::InvalidAgeThreshold)?;
                let [tens, units] = tail.as_bytes() else {
                    return Err(MdlErrorReason::InvalidAgeThreshold.into());
                };
                if !tens.is_ascii_digit() || !units.is_ascii_digit() {
                    return Err(MdlErrorReason::InvalidAgeThreshold.into());
                }
                let tens = tens
                    .checked_sub(b'0')
                    .ok_or(MdlErrorReason::LengthOverflow)?;
                let units = units
                    .checked_sub(b'0')
                    .ok_or(MdlErrorReason::LengthOverflow)?;
                Self::AgeOver(
                    tens.checked_mul(10)
                        .and_then(|n| n.checked_add(units))
                        .ok_or(MdlErrorReason::LengthOverflow)?,
                )
            }
            _ if identifier
                .strip_prefix("biometric_template_")
                .is_some_and(|tail| {
                    !tail.is_empty()
                        && tail
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                }) =>
            {
                Self::BiometricTemplate
            }
            _ => return Ok(None),
        };
        Ok(Some(known))
    }
    /// Whether ISO mandates presence on the credential, independent of disclosure.
    /// A reader cannot infer absence on a selectively disclosed presentation.
    #[must_use]
    pub const fn mandatory_on_credential(self) -> bool {
        match self {
            Self::FamilyName
            | Self::GivenName
            | Self::BirthDate
            | Self::IssueDate
            | Self::ExpiryDate
            | Self::IssuingCountry
            | Self::IssuingAuthority
            | Self::DocumentNumber
            | Self::Portrait
            | Self::DrivingPrivileges
            | Self::UnDistinguishingSign => true,
            Self::AdministrativeNumber
            | Self::Sex
            | Self::Height
            | Self::Weight
            | Self::EyeColour
            | Self::HairColour
            | Self::BirthPlace
            | Self::ResidentAddress
            | Self::PortraitCaptureDate
            | Self::AgeInYears
            | Self::AgeBirthYear
            | Self::IssuingJurisdiction
            | Self::Nationality
            | Self::ResidentCity
            | Self::ResidentState
            | Self::ResidentPostalCode
            | Self::ResidentCountry
            | Self::FamilyNameNationalCharacter
            | Self::GivenNameNationalCharacter
            | Self::SignatureUsualMark
            | Self::AgeOver(_)
            | Self::BiometricTemplate => false,
        }
    }
}
