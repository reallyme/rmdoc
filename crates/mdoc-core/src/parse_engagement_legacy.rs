// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{EngagementErrorReason, EngagementField, ErrorReason, ReaderError, WireErrorReason};
use codec_cbor::general::{Item, MajorType};

const MAX_LEGACY_SERVER_ENCODED_BYTES: usize = 16_384;

pub(crate) fn validate_legacy_servers(item: Item<'_>) -> Result<(), ReaderError> {
    if item.frame().received_bytes().len() > MAX_LEGACY_SERVER_ENCODED_BYTES {
        return Err(ErrorReason::InputTooLarge.into());
    }
    let header = item.frame().header();
    if header.major_type() != MajorType::Map {
        return Err(EngagementErrorReason::ExpectedMap(EngagementField::ServerMethods).into());
    }
    if header.argument() == Some(0) {
        return Err(EngagementErrorReason::EmptyServerMethods.into());
    }
    let mut fields = item.children().map_err(map_codec_error)?;
    while let Some(key) = fields.next() {
        let key = key.map_err(map_codec_error)?;
        let field = match key
            .frame()
            .as_text()
            .map_err(|_| EngagementErrorReason::ExpectedServerTextLabel)?
        {
            "webApi" => EngagementField::WebApi,
            "oidc" => EngagementField::Oidc,
            _ => return Err(EngagementErrorReason::UnexpectedServerField.into()),
        };
        let method = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        if method.frame().header().major_type() != MajorType::Array {
            return Err(EngagementErrorReason::ExpectedArray(field).into());
        }
        if method.frame().header().argument() != Some(3) {
            return Err(EngagementErrorReason::ServerMethodArity.into());
        }
        let mut triple = method.children().map_err(map_codec_error)?;
        let version = triple
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let version_header = version.frame().header();
        if version_header.major_type() != MajorType::Unsigned
            || version_header.argument() != Some(1)
        {
            return Err(EngagementErrorReason::UnsupportedServerVersion.into());
        }
        for field in [EngagementField::IssuerUrl, EngagementField::ServerToken] {
            let text = triple
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            text.frame()
                .as_text()
                .map_err(|_| EngagementErrorReason::ExpectedText(field))?;
        }
    }
    // Only the ISO wire schema is checked. Never resolve a URL or use a token
    // from unauthenticated engagement metadata (2021 8.2.1.2).
    Ok(())
}
