// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{ReaderError, RetrievalErrorReason, RetrievalField};
use codec_cbor::general::{Item, ItemChildren, MajorType};

pub(crate) fn uint(item: &Item<'_>, field: RetrievalField) -> Result<u64, ReaderError> {
    if item.frame().header().major_type() != MajorType::Unsigned {
        return Err(RetrievalErrorReason::ExpectedUnsigned(field).into());
    }
    Ok(item.frame().integer().map_err(map_codec_error)?.argument())
}
pub(crate) fn fields<'a>(item: &Item<'a>) -> Result<ItemChildren<'a>, ReaderError> {
    if item.frame().header().major_type() != MajorType::Map {
        return Err(RetrievalErrorReason::ExpectedMap.into());
    }
    item.children().map_err(map_codec_error)
}
pub(crate) fn label(item: &Item<'_>) -> Result<u64, ReaderError> {
    if item.frame().header().major_type() != MajorType::Unsigned {
        return Err(RetrievalErrorReason::ExpectedUnsignedLabel.into());
    }
    Ok(item.frame().integer().map_err(map_codec_error)?.argument())
}
pub(crate) fn bytes<'a>(item: &Item<'a>, field: RetrievalField) -> Result<&'a [u8], ReaderError> {
    item.frame()
        .as_bytes()
        .map_err(|_| RetrievalErrorReason::ExpectedBytes(field).into())
}
