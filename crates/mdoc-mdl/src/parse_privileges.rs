// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_wire;
use crate::{MdlDate, MdlError, MdlErrorReason, MdlText};
use codec_cbor::general::{Item, ItemChildren, MajorType};
use mdoc_core::IsoEncodingProfile;

/// Local privilege-array work bound, not an ISO category-count limit.
pub const MAX_DRIVING_PRIVILEGES: usize = 64;
/// Local code-array work bound, not a standards-defined restriction count.
pub const MAX_PRIVILEGE_CODES: usize = 64;

/// Received ISO driving privileges; an empty array differs from non-disclosure.
pub struct DrivingPrivileges<'a> {
    encoded: &'a [u8],
    profile: IsoEncodingProfile,
    count: usize,
}
impl<'a> DrivingPrivileges<'a> {
    pub(crate) fn from_item(
        item: &Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, MdlError> {
        parse_wire::typed(item, MajorType::Array)?;
        let mut count = 0_usize;
        for child in item
            .children()
            .map_err(|_| MdlErrorReason::ProviderContract)?
        {
            DrivingPrivilege::from_item(
                &child.map_err(|_| MdlErrorReason::ProviderContract)?,
                profile,
            )?;
            count = count.checked_add(1).ok_or(MdlErrorReason::LengthOverflow)?;
            if count > MAX_DRIVING_PRIVILEGES {
                return Err(MdlErrorReason::ResourceLimit.into());
            }
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            profile,
            count,
        })
    }
    /// Validate one exact ISO driving_privileges attribute value.
    /// # Errors
    /// Returns typed encoding, structure, date/code or local resource reasons.
    pub fn parse(encoded: &'a [u8], profile: IsoEncodingProfile) -> Result<Self, MdlError> {
        Self::from_item(&parse_wire::value(encoded, profile)?, profile)
    }
    /// Borrow complete original array bytes.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Number of disclosed category entries, including any repeated categories.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Whether a disclosed array explicitly contains no driving privileges.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Iterate entries preserving order and every restriction/condition.
    /// # Errors
    /// Returns a fixed codec-contract reason for an inconsistent immutable view.
    pub fn iter(&self) -> Result<DrivingPrivilegesIter<'a>, MdlError> {
        Ok(DrivingPrivilegesIter {
            children: parse_wire::value(self.encoded, self.profile)?
                .children()
                .map_err(|_| MdlErrorReason::ProviderContract)?,
            profile: self.profile,
        })
    }
}
/// Fallible received category-entry iterator.
pub struct DrivingPrivilegesIter<'a> {
    children: ItemChildren<'a>,
    profile: IsoEncodingProfile,
}
impl<'a> Iterator for DrivingPrivilegesIter<'a> {
    type Item = Result<DrivingPrivilege<'a>, MdlError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|item| {
            DrivingPrivilege::from_item(
                &item.map_err(|_| MdlErrorReason::ProviderContract)?,
                self.profile,
            )
        })
    }
}
/// A category and its dates/codes. Category presence is not a driving-right decision.
pub struct DrivingPrivilege<'a> {
    encoded: &'a [u8],
    category: MdlText<'a>,
    issue: Option<MdlDate<'a>>,
    expiry: Option<MdlDate<'a>>,
    codes: Option<PrivilegeCodes<'a>>,
}
impl<'a> DrivingPrivilege<'a> {
    fn from_item(item: &Item<'a>, profile: IsoEncodingProfile) -> Result<Self, MdlError> {
        // 2021 7.2.4 is closed; DIS 13.4.5 reserves additional text keys.
        parse_wire::fields(
            item,
            &[
                "vehicle_category_code",
                "issue_date",
                "expiry_date",
                "codes",
            ],
            profile,
        )?;
        let category = parse_wire::field(item, "vehicle_category_code")?
            .ok_or(MdlErrorReason::MissingField)?;
        let category = MdlText::unrestricted(&category)?;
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
        let codes = parse_wire::field(item, "codes")?
            .map(|item| PrivilegeCodes::from_item(&item, profile))
            .transpose()?;
        Ok(Self {
            encoded: item.frame().received_bytes(),
            category,
            issue,
            expiry,
            codes,
        })
    }
    /// Borrow exact original category entry.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow the category code without inventing cross-jurisdiction equivalences.
    #[must_use]
    pub const fn vehicle_category_code(&self) -> &MdlText<'a> {
        &self.category
    }
    /// Borrow optional category issue date.
    #[must_use]
    pub const fn issue_date(&self) -> Option<&MdlDate<'a>> {
        self.issue.as_ref()
    }
    /// Borrow optional category expiry date; absence does not mean unlimited validity.
    #[must_use]
    pub const fn expiry_date(&self) -> Option<&MdlDate<'a>> {
        self.expiry.as_ref()
    }
    /// Borrow restrictions/conditions. Present codes must be assessed before driving acceptance.
    #[must_use]
    pub const fn codes(&self) -> Option<&PrivilegeCodes<'a>> {
        self.codes.as_ref()
    }
}
/// Nonempty received restriction/condition collection.
pub struct PrivilegeCodes<'a> {
    encoded: &'a [u8],
    profile: IsoEncodingProfile,
    count: usize,
}
impl<'a> PrivilegeCodes<'a> {
    fn from_item(item: &Item<'a>, profile: IsoEncodingProfile) -> Result<Self, MdlError> {
        parse_wire::typed(item, MajorType::Array)?;
        let mut count = 0_usize;
        for child in item
            .children()
            .map_err(|_| MdlErrorReason::ProviderContract)?
        {
            PrivilegeCode::from_item(
                &child.map_err(|_| MdlErrorReason::ProviderContract)?,
                profile,
            )?;
            count = count.checked_add(1).ok_or(MdlErrorReason::LengthOverflow)?;
            if count > MAX_PRIVILEGE_CODES {
                return Err(MdlErrorReason::ResourceLimit.into());
            }
        }
        if count == 0 {
            return Err(MdlErrorReason::EmptyCodes.into());
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            profile,
            count,
        })
    }
    /// Number of codes, always at least one.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Codes are nonempty by construction.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
    /// Borrow exact complete restriction-array encoding.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Iterate codes without interpreting or dropping unknown restrictions.
    /// # Errors
    /// Returns a fixed receipt-contract failure for inconsistent immutable data.
    pub fn iter(&self) -> Result<PrivilegeCodesIter<'a>, MdlError> {
        Ok(PrivilegeCodesIter {
            children: parse_wire::value(self.encoded, self.profile)?
                .children()
                .map_err(|_| MdlErrorReason::ProviderContract)?,
            profile: self.profile,
        })
    }
}
/// Fallible restriction-code iterator.
pub struct PrivilegeCodesIter<'a> {
    children: ItemChildren<'a>,
    profile: IsoEncodingProfile,
}
impl<'a> Iterator for PrivilegeCodesIter<'a> {
    type Item = Result<PrivilegeCode<'a>, MdlError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|item| {
            PrivilegeCode::from_item(
                &item.map_err(|_| MdlErrorReason::ProviderContract)?,
                self.profile,
            )
        })
    }
}
/// Exact code/sign/value triple. Interpretation depends on a selected code dictionary.
pub struct PrivilegeCode<'a> {
    encoded: &'a [u8],
    code: MdlText<'a>,
    sign: Option<MdlText<'a>>,
    value: Option<MdlText<'a>>,
}
impl<'a> PrivilegeCode<'a> {
    fn from_item(item: &Item<'a>, profile: IsoEncodingProfile) -> Result<Self, MdlError> {
        parse_wire::fields(item, &["code", "sign", "value"], profile)?;
        let code = parse_wire::field(item, "code")?.ok_or(MdlErrorReason::MissingField)?;
        let code = MdlText::unrestricted(&code)?;
        let sign = parse_wire::field(item, "sign")?
            .map(|item| MdlText::unrestricted(&item))
            .transpose()?;
        let value = parse_wire::field(item, "value")?
            .map(|item| MdlText::unrestricted(&item))
            .transpose()?;
        Ok(Self {
            encoded: item.frame().received_bytes(),
            code,
            sign,
            value,
        })
    }
    /// Borrow original encoded code entry.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow original restriction code; unknown codes cannot be silently ignored.
    #[must_use]
    pub const fn code(&self) -> &MdlText<'a> {
        &self.code
    }
    /// Borrow optional comparison sign, whose meaning comes from the code dictionary.
    #[must_use]
    pub const fn sign(&self) -> Option<&MdlText<'a>> {
        self.sign.as_ref()
    }
    /// Borrow optional exact restriction value.
    #[must_use]
    pub const fn value(&self) -> Option<&MdlText<'a>> {
        self.value.as_ref()
    }
}
macro_rules! redacted {
    ($type:ident) => {
        impl core::fmt::Debug for $type<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($type), "(REDACTED)"))
            }
        }
    };
}
redacted!(DrivingPrivileges);
redacted!(DrivingPrivilege);
redacted!(PrivilegeCodes);
redacted!(PrivilegeCode);
