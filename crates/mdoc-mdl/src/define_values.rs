// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_wire;
use crate::{MdlError, MdlErrorReason};
use codec_cbor::general::{Item, MajorType};

const MAX_LATIN1_CHARACTERS: usize = 150;
const MAX_LATIN1_CODEPOINT: u32 = 255;
const MAX_FREE_TEXT_BYTES: usize = 8192;
const ALPHA2_BYTES: usize = 2;

/// Borrowed validated text. Original PII remains under the input owner's lifetime.
pub struct MdlText<'a> {
    text: &'a str,
}
impl<'a> MdlText<'a> {
    pub(crate) fn latin(item: &Item<'a>) -> Result<Self, MdlError> {
        let text = parse_wire::text(item)?;
        // 2021 Table 5 / DIS Table 20 use characters, not UTF-8 octets.
        if text.chars().count() > MAX_LATIN1_CHARACTERS
            || text.chars().any(|c| u32::from(c) > MAX_LATIN1_CODEPOINT)
        {
            return Err(MdlErrorReason::InvalidText.into());
        }
        Ok(Self { text })
    }
    pub(crate) fn unrestricted(item: &Item<'a>) -> Result<Self, MdlError> {
        let text = parse_wire::text(item)?;
        // Local UI/interpretation work cap, independent of ISO field definitions.
        if text.len() > MAX_FREE_TEXT_BYTES {
            return Err(MdlErrorReason::ResourceLimit.into());
        }
        Ok(Self { text })
    }
    pub(crate) fn choice(item: &Item<'a>, choices: &[&str]) -> Result<Self, MdlError> {
        let text = parse_wire::text(item)?;
        if !choices.contains(&text) {
            return Err(MdlErrorReason::InvalidCode.into());
        }
        Ok(Self { text })
    }
    /// Borrow exact received text, without case folding or normalization.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.text
    }
}
/// Borrowed two-letter country syntax; assignment and issuer authority are policy.
pub struct MdlCountry<'a> {
    text: &'a str,
}
impl<'a> MdlCountry<'a> {
    pub(crate) fn parse(item: &Item<'a>) -> Result<Self, MdlError> {
        let text = parse_wire::text(item)?;
        if text.len() != ALPHA2_BYTES || !text.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(MdlErrorReason::InvalidCountry.into());
        }
        Ok(Self { text })
    }
    /// Borrow the original alpha-2 code. Syntax does not prove current assignment.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.text
    }
}
/// Borrowed unsigned value. Explicit scalar projections become caller-owned copies.
pub struct MdlUnsigned<'a> {
    encoded: &'a [u8],
}
impl<'a> MdlUnsigned<'a> {
    pub(crate) fn parse(item: &Item<'a>) -> Result<Self, MdlError> {
        parse_wire::typed(item, MajorType::Unsigned)?;
        Ok(Self {
            encoded: item.frame().received_bytes(),
        })
    }
    /// Copy the exact full-width integer, without truncation.
    /// # Errors
    /// Returns a fixed provider-contract failure if the validated view is inconsistent.
    pub fn value(&self) -> Result<u64, MdlError> {
        let item = parse_wire::value(self.encoded, mdoc_core::IsoEncodingProfile::Iso2021)?;
        parse_wire::unsigned(&item)
    }
}
/// Borrowed boolean; false remains distinct from absent and null.
pub struct MdlFlag<'a> {
    encoded: &'a [u8],
}
impl<'a> MdlFlag<'a> {
    pub(crate) fn parse(item: &Item<'a>) -> Result<Self, MdlError> {
        item.frame()
            .as_bool()
            .map_err(|_| MdlErrorReason::IncorrectType)?;
        Ok(Self {
            encoded: item.frame().received_bytes(),
        })
    }
    /// Copy the validated boolean; the caller owns that scalar projection.
    /// # Errors
    /// Returns a fixed provider-contract failure if the immutable view is inconsistent.
    pub fn value(&self) -> Result<bool, MdlError> {
        parse_wire::value(self.encoded, mdoc_core::IsoEncodingProfile::Iso2021)?
            .frame()
            .as_bool()
            .map_err(|_| MdlErrorReason::ProviderContract.into())
    }
}
/// Borrowed binary carrier. Image/biometric decoding requires its own reviewed adapter.
pub struct MdlBytes<'a> {
    bytes: &'a [u8],
}
impl<'a> MdlBytes<'a> {
    pub(crate) fn parse(item: &Item<'a>) -> Result<Self, MdlError> {
        Ok(Self {
            bytes: item
                .frame()
                .as_bytes()
                .map_err(|_| MdlErrorReason::IncorrectType)?,
        })
    }
    /// Borrow exact binary contents. This is not image or biometric conformance proof.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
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
redacted!(MdlText);
redacted!(MdlCountry);
redacted!(MdlUnsigned);
redacted!(MdlFlag);
redacted!(MdlBytes);
