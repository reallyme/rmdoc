// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{EngagementErrorReason, EngagementField, ReaderError, WireErrorReason};
use codec_cbor::general::{Item, MajorType};

/// Exact advertised draft capabilities, never authenticated local authorization.
/// Unknown full-range integer RFU labels stay in the original map. Absence of
/// a true-only capability does not advertise support; ExtendedRequestSupport
/// separately preserves absence versus an explicit false advertisement.
pub struct DraftEngagementCapabilities<'a> {
    encoded: &'a [u8],
    handover: bool,
    reader_auth_all: bool,
    extended: Option<bool>,
}
impl<'a> DraftEngagementCapabilities<'a> {
    pub(crate) fn from_item(item: Item<'a>) -> Result<Self, ReaderError> {
        if item.frame().header().major_type() != MajorType::Map {
            return Err(EngagementErrorReason::ExpectedMap(EngagementField::Capabilities).into());
        }
        let mut fields = item.children().map_err(map_codec_error)?;
        let (mut handover, mut reader_auth_all, mut extended) = (false, false, None);
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let header = key.frame().header();
            if !matches!(
                header.major_type(),
                MajorType::Unsigned | MajorType::Negative
            ) {
                return Err(EngagementErrorReason::ExpectedIntegerLabel.into());
            }
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            if header.major_type() == MajorType::Unsigned {
                let field = match header.argument() {
                    Some(2) => Some(EngagementField::HandoverSessionEstablishmentSupport),
                    Some(3) => Some(EngagementField::ReaderAuthAllSupport),
                    Some(4) => Some(EngagementField::ExtendedRequestSupport),
                    _ => None,
                };
                if let Some(field) = field {
                    let supported = value
                        .frame()
                        .as_bool()
                        .map_err(|_| EngagementErrorReason::ExpectedBoolean(field))?;
                    // DIS 9.1 makes the first two flags true-only when present.
                    // The extended-request flag explicitly permits false.
                    match field {
                        EngagementField::ExtendedRequestSupport => extended = Some(supported),
                        _ if !supported => {
                            return Err(EngagementErrorReason::FalseCapability(field).into());
                        }
                        EngagementField::HandoverSessionEstablishmentSupport => handover = true,
                        EngagementField::ReaderAuthAllSupport => reader_auth_all = true,
                        _ => return Err(WireErrorReason::ProviderContract.into()),
                    }
                }
            }
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            handover,
            reader_auth_all,
            extended,
        })
    }
    /// Borrow original capabilities including unknown RFU entries.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Return whether handover session-establishment support was advertised.
    #[must_use]
    pub const fn handover_session_establishment_support(&self) -> bool {
        self.handover
    }
    /// Return whether ReaderAuthAll support was advertised.
    #[must_use]
    pub const fn reader_auth_all_support(&self) -> bool {
        self.reader_auth_all
    }
    /// Preserve absent versus explicit false/true extended-request support.
    #[must_use]
    pub const fn extended_request_support(&self) -> Option<bool> {
        self.extended
    }
}
impl core::fmt::Debug for DraftEngagementCapabilities<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DraftEngagementCapabilities(REDACTED)")
    }
}
