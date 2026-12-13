// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DrivingPrivileges, DrivingPrivilegesIter, MdlError, MdlErrorReason, MdlText, parse_wire,
};
use mdoc_core::IsoEncodingProfile;

/// Explicit requested EU vehicle category from Directive (EU) 2025/2205 Article 6.
/// This describes requested policy, not a received or authenticated entitlement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EuVehicleCategory {
    /// Mopeds.
    AM,
    /// Light motorcycles.
    A1,
    /// Medium motorcycles.
    A2,
    /// Motorcycles.
    A,
    /// Quadricycles.
    B1,
    /// Light vehicles.
    B,
    /// Light vehicles with trailers.
    BE,
    /// Medium-sized goods vehicles.
    C1,
    /// Goods vehicles.
    C,
    /// Medium-sized goods vehicles with trailers.
    C1E,
    /// Goods vehicles with trailers.
    CE,
    /// Medium-sized passenger vehicles.
    D1,
    /// Passenger vehicles.
    D,
    /// Medium-sized passenger vehicles with trailers.
    D1E,
    /// Passenger vehicles with trailers.
    DE,
}
impl EuVehicleCategory {
    /// Return the exact category spelling, without legal class equivalences.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AM => "AM",
            Self::A1 => "A1",
            Self::A2 => "A2",
            Self::A => "A",
            Self::B1 => "B1",
            Self::B => "B",
            Self::BE => "BE",
            Self::C1 => "C1",
            Self::C => "C",
            Self::C1E => "C1E",
            Self::CE => "CE",
            Self::D1 => "D1",
            Self::D => "D",
            Self::D1E => "D1E",
            Self::DE => "DE",
        }
    }
    /// Validate an exact Article 6 category. National extra categories use other namespaces.
    /// # Errors
    /// Returns a fixed unsupported category reason, without including its text.
    pub fn from_code(code: &str) -> Result<Self, MdlError> {
        Ok(match code {
            "AM" => Self::AM,
            "A1" => Self::A1,
            "A2" => Self::A2,
            "A" => Self::A,
            "B1" => Self::B1,
            "B" => Self::B,
            "BE" => Self::BE,
            "C1" => Self::C1,
            "C" => Self::C,
            "C1E" => Self::C1E,
            "CE" => Self::CE,
            "D1" => Self::D1,
            "D" => Self::D,
            "D1E" => Self::D1E,
            "DE" => Self::DE,
            _ => return Err(MdlErrorReason::InvalidCode.into()),
        })
    }
}
/// Regulation (EU) 2026/2266 Annex I 2(5) privileges, distinct from the ISO namespace array.
pub struct EuDrivingPrivileges<'a> {
    inner: DrivingPrivileges<'a>,
}
impl<'a> EuDrivingPrivileges<'a> {
    /// Validate EU categories, mandatory category expiry, and complete CodeEU values.
    /// Code dictionaries and restriction satisfaction remain explicit policy work.
    /// # Errors
    /// Returns fixed structure, category, date, sign/value or resource failures.
    pub fn parse(encoded: &'a [u8], profile: IsoEncodingProfile) -> Result<Self, MdlError> {
        let inner = DrivingPrivileges::parse(encoded, profile)?;
        for privilege in inner.iter()? {
            let privilege = privilege?;
            let item = parse_wire::value(privilege.as_encoded(), profile)?;
            parse_wire::fields(
                &item,
                &[
                    "vehicle_category_code",
                    "issue_date",
                    "expiry_date",
                    "codes",
                ],
                IsoEncodingProfile::Iso2021,
            )?;
            EuVehicleCategory::from_code(privilege.vehicle_category_code().as_str())?;
            privilege
                .expiry_date()
                .ok_or(MdlErrorReason::MissingField)?;
            if let Some(codes) = privilege.codes() {
                for code in codes.iter()? {
                    let code = code?;
                    let item = parse_wire::value(code.as_encoded(), profile)?;
                    parse_wire::fields(
                        &item,
                        &["code", "sign", "value"],
                        IsoEncodingProfile::Iso2021,
                    )?;
                    if let Some(sign) = code.sign() {
                        if !["<", "=", ">", "<=", ">=", "<>"].contains(&sign.as_str()) {
                            return Err(MdlErrorReason::InvalidCode.into());
                        }
                        code.value().ok_or(MdlErrorReason::MissingField)?;
                    }
                    if let Some(value) = code.value() {
                        decimal(value.as_str())?;
                    }
                }
            }
        }
        Ok(Self { inner })
    }
    /// Borrow complete original EU array bytes.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.inner.as_encoded()
    }
    /// Number of disclosed EU category entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }
    /// Whether the disclosed EU array explicitly contains no rights.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
    /// Iterate entries with every restriction, mandatory expiry and optional issue date.
    /// # Errors
    /// Returns fixed provider-contract reasons for inconsistent immutable views.
    pub fn iter(&self) -> Result<DrivingPrivilegesIter<'a>, MdlError> {
        self.inner.iter()
    }
}
fn decimal(text: &str) -> Result<(), MdlError> {
    // Annex I 2(5) requires decimal text. Preserve it; never introduce binary floats,
    // unit conversion, locale guessing, exponent notation, NaN or infinity.
    let text = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text);
    let mut point = false;
    let mut digit = false;
    for byte in text.bytes() {
        if byte.is_ascii_digit() {
            digit = true;
        } else if byte == b'.' && !point {
            point = true;
        } else {
            return Err(MdlErrorReason::InvalidCode.into());
        }
    }
    if !digit {
        return Err(MdlErrorReason::InvalidCode.into());
    }
    Ok(())
}
/// The EU-specific extension value families in Regulation (EU) 2026/2266.
pub enum EuAttributeValue<'a> {
    /// Dedicated European entitlement array.
    DrivingPrivileges(EuDrivingPrivileges<'a>),
    /// Administrative text, never automatically interpreted as unrestricted rights.
    AdministrativeInformation(MdlText<'a>),
}
/// Exact borrowed EU extension field, separate from ISO/AAMVA fields.
pub struct ParsedEuAttribute<'a> {
    identifier: &'a str,
    encoded: &'a [u8],
    value: EuAttributeValue<'a>,
}
impl<'a> ParsedEuAttribute<'a> {
    /// Validate one exact EU namespace field from Annex I 2(4)-(5).
    /// # Errors
    /// Returns fixed unknown-field, structure/type/date/code or resource failures.
    pub fn parse(
        identifier: &'a str,
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, MdlError> {
        let value = match identifier {
            "driving_privileges_eu" => {
                EuAttributeValue::DrivingPrivileges(EuDrivingPrivileges::parse(encoded, profile)?)
            }
            "administrative_information" => EuAttributeValue::AdministrativeInformation(
                MdlText::unrestricted(&parse_wire::value(encoded, profile)?)?,
            ),
            _ => return Err(MdlErrorReason::UnsupportedAttribute.into()),
        };
        Ok(Self {
            identifier,
            encoded,
            value,
        })
    }
    /// Borrow original field identifier.
    #[must_use]
    pub const fn identifier(&self) -> &'a str {
        self.identifier
    }
    /// Borrow complete original encoded value.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the interpreted value family, without an authentication claim.
    #[must_use]
    pub const fn value(&self) -> &EuAttributeValue<'a> {
        &self.value
    }
}
impl core::fmt::Debug for EuDrivingPrivileges<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EuDrivingPrivileges(REDACTED)")
    }
}
impl core::fmt::Debug for ParsedEuAttribute<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ParsedEuAttribute(REDACTED)")
    }
}
impl core::fmt::Debug for EuAttributeValue<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EuAttributeValue(REDACTED)")
    }
}
