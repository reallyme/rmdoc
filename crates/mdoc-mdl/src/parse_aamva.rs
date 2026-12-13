// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DomesticDrivingPrivileges, MdlDate, MdlError, MdlErrorReason, MdlText, MdlUnsigned, parse_wire,
};
use mdoc_core::IsoEncodingProfile;

/// Exact AAMVA 1.6 field identity. Legacy and replacement identifiers stay distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AamvaAttribute {
    /// AAMVA `domestic_driving_privileges`.
    DomesticDrivingPrivileges,
    /// AAMVA `name_suffix`.
    NameSuffix,
    /// AAMVA `organ_donor`.
    OrganDonor,
    /// AAMVA `veteran`.
    Veteran,
    /// AAMVA `family_name_truncation`.
    FamilyNameTruncation,
    /// AAMVA `given_name_truncation`.
    GivenNameTruncation,
    /// AAMVA `aka_family_name.v2`.
    AkaFamilyNameV2,
    /// AAMVA `aka_given_name.v2`.
    AkaGivenNameV2,
    /// AAMVA `aka_suffix`.
    AkaSuffix,
    /// AAMVA `weight_range`.
    WeightRange,
    /// AAMVA `race_ethnicity`.
    RaceEthnicity,
    /// AAMVA `sex`.
    Sex,
    /// AAMVA `first_name`.
    FirstName,
    /// AAMVA `middle_names`.
    MiddleNames,
    /// AAMVA `first_name_truncation`.
    FirstNameTruncation,
    /// AAMVA `middle_names_truncation`.
    MiddleNamesTruncation,
    /// AAMVA `EDL_credential`.
    EdlCredential,
    /// AAMVA `EDL_credential.v2`.
    EdlCredentialV2,
    /// AAMVA `DHS_compliance`.
    DhsCompliance,
    /// AAMVA `resident_county`.
    ResidentCounty,
    /// AAMVA `resident_county.v2`.
    ResidentCountyV2,
    /// AAMVA `hazmat_endorsement_expiration_date`.
    HazmatEndorsementExpirationDate,
    /// AAMVA `CDL_indicator`.
    CdlIndicator,
    /// AAMVA `CDL_non_domiciled`.
    CdlNonDomiciled,
    /// AAMVA `CDL_non_domiciled.v2`.
    CdlNonDomiciledV2,
    /// AAMVA `DHS_compliance_text`.
    DhsComplianceText,
    /// AAMVA `DHS_temporary_lawful_status`.
    DhsTemporaryLawfulStatus,
}
impl AamvaAttribute {
    /// Classify an exact AAMVA 1.6 identifier without alias or namespace fallback.
    #[must_use]
    pub fn from_identifier(name: &str) -> Option<Self> {
        Some(match name {
            "domestic_driving_privileges" => Self::DomesticDrivingPrivileges,
            "name_suffix" => Self::NameSuffix,
            "organ_donor" => Self::OrganDonor,
            "veteran" => Self::Veteran,
            "family_name_truncation" => Self::FamilyNameTruncation,
            "given_name_truncation" => Self::GivenNameTruncation,
            "aka_family_name.v2" => Self::AkaFamilyNameV2,
            "aka_given_name.v2" => Self::AkaGivenNameV2,
            "aka_suffix" => Self::AkaSuffix,
            "weight_range" => Self::WeightRange,
            "race_ethnicity" => Self::RaceEthnicity,
            "sex" => Self::Sex,
            "first_name" => Self::FirstName,
            "middle_names" => Self::MiddleNames,
            "first_name_truncation" => Self::FirstNameTruncation,
            "middle_names_truncation" => Self::MiddleNamesTruncation,
            "EDL_credential" => Self::EdlCredential,
            "EDL_credential.v2" => Self::EdlCredentialV2,
            "DHS_compliance" => Self::DhsCompliance,
            "resident_county" => Self::ResidentCounty,
            "resident_county.v2" => Self::ResidentCountyV2,
            "hazmat_endorsement_expiration_date" => Self::HazmatEndorsementExpirationDate,
            "CDL_indicator" => Self::CdlIndicator,
            "CDL_non_domiciled" => Self::CdlNonDomiciled,
            "CDL_non_domiciled.v2" => Self::CdlNonDomiciledV2,
            "DHS_compliance_text" => Self::DhsComplianceText,
            "DHS_temporary_lawful_status" => Self::DhsTemporaryLawfulStatus,
            _ => return None,
        })
    }
}
/// Typed AAMVA value families, preserving each exact received representation.
pub enum AamvaAttributeValue<'a> {
    /// Character/range/choice-checked text; external dictionaries remain explicit.
    Text(MdlText<'a>),
    /// Unsigned range-checked indicator/code, distinct from booleans.
    Unsigned(MdlUnsigned<'a>),
    /// Full-date endorsement expiry.
    Date(MdlDate<'a>),
    /// Domestic class, restriction and endorsement structures.
    DomesticPrivileges(DomesticDrivingPrivileges<'a>),
}
/// Exact borrowed AAMVA 1.6 attribute. Parsing never establishes REAL ID acceptance.
pub struct ParsedAamvaAttribute<'a> {
    identifier: &'a str,
    field: AamvaAttribute,
    encoded: &'a [u8],
    value: AamvaAttributeValue<'a>,
}
impl<'a> ParsedAamvaAttribute<'a> {
    /// Validate a known AAMVA 1.6 field using the supplied ISO wire encoding target.
    /// Deprecated fields remain readable; missing fields are never inferred false.
    /// # Errors
    /// Returns fixed unknown-field, type, choice, date or resource failures.
    pub fn parse(
        identifier: &'a str,
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, MdlError> {
        let field = AamvaAttribute::from_identifier(identifier)
            .ok_or(MdlErrorReason::UnsupportedAttribute)?;
        let item = parse_wire::value(encoded, profile)?;
        use AamvaAttribute as F;
        let value = match field {
            F::DomesticDrivingPrivileges => AamvaAttributeValue::DomesticPrivileges(
                DomesticDrivingPrivileges::from_item(&item, profile)?,
            ),
            F::OrganDonor
            | F::Veteran
            | F::EdlCredentialV2
            | F::CdlIndicator
            | F::CdlNonDomiciled
            | F::CdlNonDomiciledV2
            | F::DhsTemporaryLawfulStatus => {
                let value = MdlUnsigned::parse(&item)?;
                if value.value()? != 1 {
                    return Err(MdlErrorReason::InvalidCode.into());
                }
                AamvaAttributeValue::Unsigned(value)
            }
            F::EdlCredential => {
                let value = MdlUnsigned::parse(&item)?;
                if ![1, 2].contains(&value.value()?) {
                    return Err(MdlErrorReason::InvalidCode.into());
                }
                AamvaAttributeValue::Unsigned(value)
            }
            F::WeightRange => {
                const MAX_WEIGHT_RANGE: u64 = 9;
                let value = MdlUnsigned::parse(&item)?;
                if value.value()? > MAX_WEIGHT_RANGE {
                    return Err(MdlErrorReason::InvalidCode.into());
                }
                AamvaAttributeValue::Unsigned(value)
            }
            F::Sex => {
                let value = MdlUnsigned::parse(&item)?;
                // AAMVA adapted 7.2.9:9 is not specified, distinct from ISO 5218's
                // not-applicable meaning. Never merge these namespace-qualified codes.
                if ![1, 2, 9].contains(&value.value()?) {
                    return Err(MdlErrorReason::InvalidCode.into());
                }
                AamvaAttributeValue::Unsigned(value)
            }
            F::NameSuffix | F::AkaSuffix => AamvaAttributeValue::Text(MdlText::choice(
                &item,
                &[
                    "JR", "SR", "1ST", "I", "2ND", "II", "3RD", "III", "4TH", "IV", "5TH", "V",
                    "6TH", "VI", "7TH", "VII", "8TH", "VIII", "9TH", "IX",
                ],
            )?),
            F::FamilyNameTruncation
            | F::GivenNameTruncation
            | F::FirstNameTruncation
            | F::MiddleNamesTruncation => {
                AamvaAttributeValue::Text(MdlText::choice(&item, &["T", "N", "U"])?)
            }
            F::DhsCompliance => AamvaAttributeValue::Text(MdlText::choice(&item, &["F", "N"])?),
            F::AkaFamilyNameV2 | F::AkaGivenNameV2 | F::FirstName | F::MiddleNames => {
                AamvaAttributeValue::Text(MdlText::latin(&item)?)
            }
            F::ResidentCounty | F::ResidentCountyV2 => {
                const COUNTY_CODE_DIGITS: usize = 3;
                let text = MdlText::unrestricted(&item)?;
                if text.as_str().len() != COUNTY_CODE_DIGITS
                    || !text.as_str().bytes().all(|c| c.is_ascii_digit())
                {
                    return Err(MdlErrorReason::InvalidCode.into());
                }
                AamvaAttributeValue::Text(text)
            }
            F::HazmatEndorsementExpirationDate => {
                AamvaAttributeValue::Date(MdlDate::parse(&item, false)?)
            }
            F::DhsComplianceText | F::RaceEthnicity => {
                AamvaAttributeValue::Text(MdlText::unrestricted(&item)?)
            }
        };
        Ok(Self {
            identifier,
            field,
            encoded,
            value,
        })
    }
    /// Borrow the original identifier, retaining legacy/v2 selection.
    #[must_use]
    pub const fn identifier(&self) -> &'a str {
        self.identifier
    }
    /// Return the known field identity, separate from its value.
    #[must_use]
    pub const fn field(&self) -> AamvaAttribute {
        self.field
    }
    /// Borrow the complete received encoding.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the typed value; no jurisdictional entitlement is inferred.
    #[must_use]
    pub const fn value(&self) -> &AamvaAttributeValue<'a> {
        &self.value
    }
}
impl core::fmt::Debug for ParsedAamvaAttribute<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ParsedAamvaAttribute(REDACTED)")
    }
}
impl core::fmt::Debug for AamvaAttributeValue<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AamvaAttributeValue(REDACTED)")
    }
}
