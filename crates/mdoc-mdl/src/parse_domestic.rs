// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MdlDate, MdlError, MdlErrorReason, MdlText, parse_wire};
use codec_cbor::general::{Item, ItemChildren, MajorType};
use mdoc_core::IsoEncodingProfile;
const MAX_DOMESTIC_ENTRIES: usize = 64;
const MAX_DOMESTIC_CODES: usize = 64;

/// Received AAMVA domestic privileges, including explicitly empty arrays/entries.
pub struct DomesticDrivingPrivileges<'a> {
    encoded: &'a [u8],
    profile: IsoEncodingProfile,
    count: usize,
}
impl<'a> DomesticDrivingPrivileges<'a> {
    pub(crate) fn from_item(
        item: &Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, MdlError> {
        parse_wire::typed(item, MajorType::Array)?;
        let mut count = 0usize;
        for child in item
            .children()
            .map_err(|_| MdlErrorReason::ProviderContract)?
        {
            DomesticDrivingPrivilege::from_item(
                &child.map_err(|_| MdlErrorReason::ProviderContract)?,
                profile,
            )?;
            count = count.checked_add(1).ok_or(MdlErrorReason::LengthOverflow)?;
            if count > MAX_DOMESTIC_ENTRIES {
                return Err(MdlErrorReason::ResourceLimit.into());
            }
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            profile,
            count,
        })
    }
    /// Validate an exact AAMVA 1.6 domestic privilege array.
    /// # Errors
    /// Returns fixed structure/type/date/resource failures.
    pub fn parse(encoded: &'a [u8], profile: IsoEncodingProfile) -> Result<Self, MdlError> {
        Self::from_item(&parse_wire::value(encoded, profile)?, profile)
    }
    /// Borrow the complete original array.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Number of entries; an empty array grants no driving entitlement.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Whether the disclosed privilege array is explicitly empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Iterate original entries without class-code conversions.
    /// # Errors
    /// Returns fixed provider-contract reasons on inconsistent immutable views.
    pub fn iter(&self) -> Result<DomesticPrivilegesIter<'a>, MdlError> {
        Ok(DomesticPrivilegesIter {
            children: parse_wire::value(self.encoded, self.profile)?
                .children()
                .map_err(|_| MdlErrorReason::ProviderContract)?,
            profile: self.profile,
        })
    }
}
/// Fallible domestic privilege iterator.
pub struct DomesticPrivilegesIter<'a> {
    children: ItemChildren<'a>,
    profile: IsoEncodingProfile,
}
impl<'a> Iterator for DomesticPrivilegesIter<'a> {
    type Item = Result<DomesticDrivingPrivilege<'a>, MdlError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|child| {
            DomesticDrivingPrivilege::from_item(
                &child.map_err(|_| MdlErrorReason::ProviderContract)?,
                self.profile,
            )
        })
    }
}
/// One domestic privilege entry with every class/restriction/endorsement retained.
pub struct DomesticDrivingPrivilege<'a> {
    encoded: &'a [u8],
    class: Option<DomesticVehicleClass<'a>>,
    restrictions: Option<DomesticVehicleCodes<'a>>,
    endorsements: Option<DomesticVehicleCodes<'a>>,
}
impl<'a> DomesticDrivingPrivilege<'a> {
    fn from_item(item: &Item<'a>, profile: IsoEncodingProfile) -> Result<Self, MdlError> {
        // AAMVA 1.6 adapted 7.2.4 defines closed structures independently of ISO RFU.
        parse_wire::fields(
            item,
            &[
                "domestic_vehicle_class",
                "domestic_vehicle_restrictions",
                "domestic_vehicle_endorsements",
            ],
            IsoEncodingProfile::Iso2021,
        )?;
        let class = parse_wire::field(item, "domestic_vehicle_class")?
            .map(|item| DomesticVehicleClass::from_item(&item))
            .transpose()?;
        let restrictions = parse_wire::field(item, "domestic_vehicle_restrictions")?
            .map(|item| DomesticVehicleCodes::from_item(&item, profile, CodeKind::Restriction))
            .transpose()?;
        let endorsements = parse_wire::field(item, "domestic_vehicle_endorsements")?
            .map(|item| DomesticVehicleCodes::from_item(&item, profile, CodeKind::Endorsement))
            .transpose()?;
        Ok(Self {
            encoded: item.frame().received_bytes(),
            class,
            restrictions,
            endorsements,
        })
    }
    /// Borrow original entry bytes, including an explicitly empty map if disclosed.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow optional domestic class, without inferring a class when absent.
    #[must_use]
    pub const fn vehicle_class(&self) -> Option<&DomesticVehicleClass<'a>> {
        self.class.as_ref()
    }
    /// Borrow nonempty restrictions, all of which require jurisdictional assessment.
    #[must_use]
    pub const fn restrictions(&self) -> Option<&DomesticVehicleCodes<'a>> {
        self.restrictions.as_ref()
    }
    /// Borrow nonempty endorsements, without promoting them into unrestricted rights.
    #[must_use]
    pub const fn endorsements(&self) -> Option<&DomesticVehicleCodes<'a>> {
        self.endorsements.as_ref()
    }
}
/// Domestic class whose code/description meanings come from its issuing authority.
pub struct DomesticVehicleClass<'a> {
    code: MdlText<'a>,
    description: MdlText<'a>,
    issue: Option<MdlDate<'a>>,
    expiry: Option<MdlDate<'a>>,
}
impl<'a> DomesticVehicleClass<'a> {
    fn from_item(item: &Item<'a>) -> Result<Self, MdlError> {
        parse_wire::fields(
            item,
            &[
                "domestic_vehicle_class_code",
                "domestic_vehicle_class_description",
                "issue_date",
                "expiry_date",
            ],
            IsoEncodingProfile::Iso2021,
        )?;
        let code = parse_wire::field(item, "domestic_vehicle_class_code")?
            .ok_or(MdlErrorReason::MissingField)?;
        let description = parse_wire::field(item, "domestic_vehicle_class_description")?
            .ok_or(MdlErrorReason::MissingField)?;
        let issue = parse_wire::field(item, "issue_date")?
            .map(|item| MdlDate::parse(&item, false))
            .transpose()?;
        let expiry = parse_wire::field(item, "expiry_date")?
            .map(|item| MdlDate::parse(&item, false))
            .transpose()?;
        if let (Some(issue), Some(expiry)) = (&issue, &expiry)
            && issue.as_str() > expiry.as_str()
        {
            return Err(MdlErrorReason::InvalidDateInterval.into());
        }
        Ok(Self {
            code: MdlText::unrestricted(&code)?,
            description: MdlText::unrestricted(&description)?,
            issue,
            expiry,
        })
    }
    /// Borrow exact domestic category code.
    #[must_use]
    pub const fn code(&self) -> &MdlText<'a> {
        &self.code
    }
    /// Borrow its original description.
    #[must_use]
    pub const fn description(&self) -> &MdlText<'a> {
        &self.description
    }
    /// Borrow optional class issue date.
    #[must_use]
    pub const fn issue_date(&self) -> Option<&MdlDate<'a>> {
        self.issue.as_ref()
    }
    /// Borrow optional class expiry date; absence is not unlimited validity.
    #[must_use]
    pub const fn expiry_date(&self) -> Option<&MdlDate<'a>> {
        self.expiry.as_ref()
    }
}
#[derive(Clone, Copy)]
enum CodeKind {
    Restriction,
    Endorsement,
}
impl CodeKind {
    const fn keys(self) -> (&'static str, &'static str) {
        match self {
            Self::Restriction => (
                "domestic_vehicle_restriction_code",
                "domestic_vehicle_restriction_description",
            ),
            Self::Endorsement => (
                "domestic_vehicle_endorsement_code",
                "domestic_vehicle_endorsement_description",
            ),
        }
    }
}
/// Nonempty, kind-specific domestic restriction or endorsement collection.
pub struct DomesticVehicleCodes<'a> {
    encoded: &'a [u8],
    profile: IsoEncodingProfile,
    kind: CodeKind,
    count: usize,
}
impl<'a> DomesticVehicleCodes<'a> {
    fn from_item(
        item: &Item<'a>,
        profile: IsoEncodingProfile,
        kind: CodeKind,
    ) -> Result<Self, MdlError> {
        parse_wire::typed(item, MajorType::Array)?;
        let mut count = 0usize;
        for child in item
            .children()
            .map_err(|_| MdlErrorReason::ProviderContract)?
        {
            DomesticVehicleCode::from_item(
                &child.map_err(|_| MdlErrorReason::ProviderContract)?,
                kind,
            )?;
            count = count.checked_add(1).ok_or(MdlErrorReason::LengthOverflow)?;
            if count > MAX_DOMESTIC_CODES {
                return Err(MdlErrorReason::ResourceLimit.into());
            }
        }
        if count == 0 {
            return Err(MdlErrorReason::EmptyCodes.into());
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            profile,
            kind,
            count,
        })
    }
    /// Borrow the original code collection.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Number of codes, always nonzero.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Collections are nonempty by construction.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
    /// Iterate original codes and descriptions.
    /// # Errors
    /// Returns fixed provider-contract reasons for inconsistent immutable views.
    pub fn iter(&self) -> Result<DomesticVehicleCodesIter<'a>, MdlError> {
        Ok(DomesticVehicleCodesIter {
            children: parse_wire::value(self.encoded, self.profile)?
                .children()
                .map_err(|_| MdlErrorReason::ProviderContract)?,
            kind: self.kind,
        })
    }
}
/// Fallible domestic restriction/endorsement iterator.
pub struct DomesticVehicleCodesIter<'a> {
    children: ItemChildren<'a>,
    kind: CodeKind,
}
impl<'a> Iterator for DomesticVehicleCodesIter<'a> {
    type Item = Result<DomesticVehicleCode<'a>, MdlError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|child| {
            DomesticVehicleCode::from_item(
                &child.map_err(|_| MdlErrorReason::ProviderContract)?,
                self.kind,
            )
        })
    }
}
/// One domestic restriction/endorsement with its mandatory description.
pub struct DomesticVehicleCode<'a> {
    encoded: &'a [u8],
    code: Option<MdlText<'a>>,
    description: MdlText<'a>,
}
impl<'a> DomesticVehicleCode<'a> {
    fn from_item(item: &Item<'a>, kind: CodeKind) -> Result<Self, MdlError> {
        let (code_key, description_key) = kind.keys();
        parse_wire::fields(
            item,
            &[code_key, description_key],
            IsoEncodingProfile::Iso2021,
        )?;
        let code = parse_wire::field(item, code_key)?
            .map(|item| MdlText::unrestricted(&item))
            .transpose()?;
        let description =
            parse_wire::field(item, description_key)?.ok_or(MdlErrorReason::MissingField)?;
        Ok(Self {
            encoded: item.frame().received_bytes(),
            code,
            description: MdlText::unrestricted(&description)?,
        })
    }
    /// Borrow complete original entry bytes.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow optional code; missing code does not erase its mandatory description.
    #[must_use]
    pub const fn code(&self) -> Option<&MdlText<'a>> {
        self.code.as_ref()
    }
    /// Borrow the exact mandatory description.
    #[must_use]
    pub const fn description(&self) -> &MdlText<'a> {
        &self.description
    }
}
macro_rules! redacted {
    ($name:ident) => {
        impl core::fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(REDACTED)"))
            }
        }
    };
}
redacted!(DomesticDrivingPrivileges);
redacted!(DomesticDrivingPrivilege);
redacted!(DomesticVehicleClass);
redacted!(DomesticVehicleCodes);
redacted!(DomesticVehicleCode);
