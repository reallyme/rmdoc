// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MAX_MDL_VALUE_BYTES, MdlError, MdlErrorReason};
use codec_cbor::general::{Item, MajorType};
use mdoc_core::{IsoEncodingProfile, validate_iso_value};

pub(crate) fn value(input: &[u8], profile: IsoEncodingProfile) -> Result<Item<'_>, MdlError> {
    Ok(validate_iso_value::<MAX_MDL_VALUE_BYTES>(input, profile)?)
}
pub(crate) fn typed(item: &Item<'_>, expected: MajorType) -> Result<(), MdlError> {
    if item.frame().header().major_type() != expected {
        return Err(MdlErrorReason::IncorrectType.into());
    }
    Ok(())
}
pub(crate) fn text<'a>(item: &Item<'a>) -> Result<&'a str, MdlError> {
    item.frame()
        .as_text()
        .map_err(|_| MdlErrorReason::IncorrectType.into())
}
pub(crate) fn unsigned(item: &Item<'_>) -> Result<u64, MdlError> {
    typed(item, MajorType::Unsigned)?;
    Ok(item
        .frame()
        .integer()
        .map_err(|_| MdlErrorReason::ProviderContract)?
        .argument())
}
pub(crate) fn field<'a>(item: &Item<'a>, name: &str) -> Result<Option<Item<'a>>, MdlError> {
    typed(item, MajorType::Map)?;
    let mut children = item
        .children()
        .map_err(|_| MdlErrorReason::ProviderContract)?;
    while let Some(key) = children.next() {
        let key = key.map_err(|_| MdlErrorReason::ProviderContract)?;
        let value = children
            .next()
            .ok_or(MdlErrorReason::ProviderContract)?
            .map_err(|_| MdlErrorReason::ProviderContract)?;
        if text(&key)? == name {
            return Ok(Some(value));
        }
    }
    Ok(None)
}
pub(crate) fn fields(
    item: &Item<'_>,
    allowed: &[&str],
    profile: IsoEncodingProfile,
) -> Result<(), MdlError> {
    typed(item, MajorType::Map)?;
    let mut children = item
        .children()
        .map_err(|_| MdlErrorReason::ProviderContract)?;
    while let Some(key) = children.next() {
        let key = key.map_err(|_| MdlErrorReason::ProviderContract)?;
        children
            .next()
            .ok_or(MdlErrorReason::ProviderContract)?
            .map_err(|_| MdlErrorReason::ProviderContract)?;
        if !allowed.contains(&text(&key)?) && profile == IsoEncodingProfile::Iso2021 {
            return Err(MdlErrorReason::UnexpectedField.into());
        }
    }
    Ok(())
}
