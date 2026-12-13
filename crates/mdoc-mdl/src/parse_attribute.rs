// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_wire;
use crate::{
    DrivingPrivileges, IsoAttribute, MdlBytes, MdlCountry, MdlDate, MdlError, MdlErrorReason,
    MdlFlag, MdlText, MdlUnsigned,
};
use mdoc_core::IsoEncodingProfile;

/// Typed ISO value families. Values borrow original bytes; no authentication is implied.
pub enum IsoAttributeValue<'a> {
    /// ISO Latin1 or explicitly UTF-8 text, validated according to the attribute.
    Text(MdlText<'a>),
    /// Validated date envelope and calendar text.
    Date(MdlDate<'a>),
    /// Alpha-2 country syntax. Issuer/certificate and assignment checks remain policy.
    Country(MdlCountry<'a>),
    /// Protected borrowed unsigned integer carrier.
    Unsigned(MdlUnsigned<'a>),
    /// Boolean age attestation; false differs from undisclosed.
    Flag(MdlFlag<'a>),
    /// Exact portrait, signature or biometric carrier; content validation is separate.
    Bytes(MdlBytes<'a>),
    /// Category entries with all dates and restrictions retained.
    DrivingPrivileges(DrivingPrivileges<'a>),
}
/// Known ISO mDL attribute, validated without copying disclosed identity data.
///
/// The value cannot escape the original owner:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, SensitiveBytes};
/// use mdoc_mdl::{MdlError, ParsedIsoAttribute};
/// fn invalid_owner() -> Result<ParsedIsoAttribute<'static>, MdlError> {
///     let owner = SensitiveBytes::<64>::copy_from_slice(b"\x61A")?;
///     ParsedIsoAttribute::parse("family_name", owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct ParsedIsoAttribute<'a> {
    identifier: &'a str,
    field: IsoAttribute,
    encoded: &'a [u8],
    value: IsoAttributeValue<'a>,
}
impl<'a> ParsedIsoAttribute<'a> {
    /// Interpret one exact ISO namespace attribute according to the selected edition.
    /// Unknown extensions receive an explicit unsupported reason; callers may retain
    /// their original wire values separately without assigning known semantics.
    /// # Errors
    /// Returns fixed syntax/type/calendar/choice/text/resource reasons.
    pub fn parse(
        identifier: &'a str,
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, MdlError> {
        let field = IsoAttribute::from_identifier(identifier)?
            .ok_or(MdlErrorReason::UnsupportedAttribute)?;
        let item = parse_wire::value(encoded, profile)?;
        use IsoAttribute as F;
        let value = match field {
            F::BirthDate => IsoAttributeValue::Date(MdlDate::parse(&item, false)?),
            F::IssueDate | F::ExpiryDate => IsoAttributeValue::Date(MdlDate::parse(&item, true)?),
            F::PortraitCaptureDate => {
                let date = MdlDate::parse(&item, true)?;
                if date.kind() != crate::MdlDateKind::UtcTimestamp {
                    return Err(MdlErrorReason::InvalidDate.into());
                }
                IsoAttributeValue::Date(date)
            }
            F::IssuingCountry | F::Nationality | F::ResidentCountry => {
                IsoAttributeValue::Country(MdlCountry::parse(&item)?)
            }
            F::AgeOver(_) => IsoAttributeValue::Flag(MdlFlag::parse(&item)?),
            F::Height | F::Weight | F::AgeInYears | F::AgeBirthYear => {
                IsoAttributeValue::Unsigned(MdlUnsigned::parse(&item)?)
            }
            F::Sex => {
                let number = MdlUnsigned::parse(&item)?;
                if ![0, 1, 2, 9].contains(&number.value()?) {
                    return Err(MdlErrorReason::InvalidCode.into());
                }
                IsoAttributeValue::Unsigned(number)
            }
            F::EyeColour => IsoAttributeValue::Text(MdlText::choice(
                &item,
                &[
                    "black",
                    "blue",
                    "brown",
                    "dichromatic",
                    "grey",
                    "green",
                    "hazel",
                    "maroon",
                    "pink",
                    "unknown",
                ],
            )?),
            F::HairColour => IsoAttributeValue::Text(MdlText::choice(
                &item,
                &[
                    "bald", "black", "blond", "brown", "grey", "red", "auburn", "sandy", "white",
                    "unknown",
                ],
            )?),
            F::Portrait | F::SignatureUsualMark | F::BiometricTemplate => {
                IsoAttributeValue::Bytes(MdlBytes::parse(&item)?)
            }
            F::DrivingPrivileges => {
                IsoAttributeValue::DrivingPrivileges(DrivingPrivileges::from_item(&item, profile)?)
            }
            F::FamilyNameNationalCharacter
            | F::GivenNameNationalCharacter
            | F::UnDistinguishingSign => IsoAttributeValue::Text(MdlText::unrestricted(&item)?),
            F::IssuingJurisdiction => {
                let text = MdlText::unrestricted(&item)?;
                let bytes = text.as_str().as_bytes();
                if !(4..=6).contains(&bytes.len())
                    || bytes.get(2) != Some(&b'-')
                    || !bytes
                        .get(..2)
                        .is_some_and(|b| b.iter().all(u8::is_ascii_uppercase))
                    || !bytes.get(3..).is_some_and(|b| {
                        b.iter()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                    })
                {
                    return Err(MdlErrorReason::InvalidCountry.into());
                }
                IsoAttributeValue::Text(text)
            }
            F::FamilyName
            | F::GivenName
            | F::IssuingAuthority
            | F::DocumentNumber
            | F::AdministrativeNumber
            | F::BirthPlace
            | F::ResidentAddress
            | F::ResidentCity
            | F::ResidentState
            | F::ResidentPostalCode => IsoAttributeValue::Text(MdlText::latin(&item)?),
        };
        Ok(Self {
            identifier,
            field,
            encoded,
            value,
        })
    }
    /// Borrow the original qualified-name component, without reconstructing age names.
    #[must_use]
    pub const fn identifier(&self) -> &'a str {
        self.identifier
    }
    /// Known semantic field identity, independent of the disclosed value.
    #[must_use]
    pub const fn field(&self) -> IsoAttribute {
        self.field
    }
    /// Borrow complete original encoded value.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the validated semantic value family.
    #[must_use]
    pub const fn value(&self) -> &IsoAttributeValue<'a> {
        &self.value
    }
}
impl core::fmt::Debug for ParsedIsoAttribute<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ParsedIsoAttribute(REDACTED)")
    }
}
impl core::fmt::Debug for IsoAttributeValue<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IsoAttributeValue(REDACTED)")
    }
}
