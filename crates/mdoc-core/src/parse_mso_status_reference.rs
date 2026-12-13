// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{MsoErrorReason as Reason, MsoField, ReaderError, WireErrorReason};
use codec_cbor::general::{Item, MajorType};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Borrowed identifier-list reference from an unverified draft MSO.
///
/// DIS 12.3.6.4 defines the wire fields. The identifier can be correlating data;
/// its lifetime and destruction remain with the protected original MSO owner.
/// Neither a URI nor a supplied certificate establishes a trusted status source.
pub struct UnverifiedIdentifierListReference<'a> {
    reference: Reference<'a>,
    identifier: &'a [u8],
}

/// Borrowed indexed status-list reference from an unverified draft MSO.
///
/// DIS 12.3.6.5 adopts Token Status List draft 12 section 6.3 for idx/uri and
/// adds optional certificate bytes. No narrowing, URI normalization, fetching,
/// certificate parsing or list-status decision takes place in this wire view.
pub struct UnverifiedStatusListReference<'a> {
    reference: Reference<'a>,
    index: Zeroizing<u64>,
}

struct Reference<'a> {
    encoded: &'a [u8],
    uri: &'a str,
    certificate: Option<&'a [u8]>,
}

enum Position<'a> {
    Identifier(&'a [u8]),
    Index(Zeroizing<u64>),
}

impl<'a> UnverifiedIdentifierListReference<'a> {
    pub(crate) fn from_item(item: Item<'a>) -> Result<Self, ReaderError> {
        let (reference, position) = parse_reference(item, MsoField::IdentifierList)?;
        let Position::Identifier(identifier) = position else {
            return Err(WireErrorReason::ProviderContract.into());
        };
        Ok(Self {
            reference,
            identifier,
        })
    }

    /// Borrow the exact original reference map, including text RFU entries.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.reference.encoded
    }

    /// Borrow the exact identifier; an empty byte string is permitted by its schema.
    #[must_use]
    pub const fn identifier(&self) -> &'a [u8] {
        self.identifier
    }

    /// Borrow unvalidated URI text. Validate syntax and destination before any I/O.
    #[must_use]
    pub const fn unvalidated_uri(&self) -> &'a str {
        self.reference.uri
    }

    /// Borrow unverified DER input; this is not an installed trust anchor.
    #[must_use]
    pub const fn unverified_certificate(&self) -> Option<&'a [u8]> {
        self.reference.certificate
    }
}

impl<'a> UnverifiedStatusListReference<'a> {
    pub(crate) fn from_item(item: Item<'a>) -> Result<Self, ReaderError> {
        let (reference, position) = parse_reference(item, MsoField::StatusList)?;
        let Position::Index(index) = position else {
            return Err(WireErrorReason::ProviderContract.into());
        };
        Ok(Self { reference, index })
    }

    /// Borrow the exact original reference map, including unknown text entries.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.reference.encoded
    }

    /// Return the complete unsigned index, without asserting list bounds or status.
    #[must_use]
    pub fn index(&self) -> u64 {
        *self.index
    }

    /// Borrow unvalidated URI text. Validate syntax and destination before any I/O.
    #[must_use]
    pub const fn unvalidated_uri(&self) -> &'a str {
        self.reference.uri
    }

    /// Borrow unverified DER input; this is not an installed trust anchor.
    #[must_use]
    pub const fn unverified_certificate(&self) -> Option<&'a [u8]> {
        self.reference.certificate
    }
}

fn parse_reference<'a>(
    item: Item<'a>,
    field: MsoField,
) -> Result<(Reference<'a>, Position<'a>), ReaderError> {
    if item.frame().header().major_type() != MajorType::Map {
        return Err(Reason::ExpectedMap(field).into());
    }
    let mut fields = item.children().map_err(map_codec_error)?;
    let (mut position, mut uri, mut certificate) = (None, None, None);
    while let Some(key) = fields.next() {
        let key = key.map_err(map_codec_error)?;
        let key = key.frame().as_text().map_err(|_| Reason::ExpectedTextKey)?;
        let value = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        match key {
            "id" if field == MsoField::IdentifierList => {
                position = Some(Position::Identifier(bytes(
                    &value,
                    MsoField::StatusIdentifier,
                )?));
            }
            "idx" if field == MsoField::StatusList => {
                if value.frame().header().major_type() != MajorType::Unsigned {
                    return Err(Reason::ExpectedUnsigned(MsoField::StatusIndex).into());
                }
                position = Some(Position::Index(Zeroizing::new(
                    value.frame().integer().map_err(map_codec_error)?.argument(),
                )));
            }
            "uri" => {
                uri = Some(
                    value
                        .frame()
                        .as_text()
                        .map_err(|_| Reason::ExpectedText(MsoField::StatusUri))?,
                )
            }
            "certificate" => certificate = Some(bytes(&value, MsoField::StatusCertificate)?),
            // DIS 8.3: future text fields grant no understood status semantics.
            _ => {}
        }
    }
    let position_field = if field == MsoField::IdentifierList {
        MsoField::StatusIdentifier
    } else {
        MsoField::StatusIndex
    };
    Ok((
        Reference {
            encoded: item.frame().received_bytes(),
            uri: uri.ok_or(Reason::MissingField(MsoField::StatusUri))?,
            certificate,
        },
        position.ok_or(Reason::MissingField(position_field))?,
    ))
}

fn bytes<'a>(item: &Item<'a>, field: MsoField) -> Result<&'a [u8], ReaderError> {
    item.frame()
        .as_bytes()
        .map_err(|_| Reason::ExpectedBytes(field).into())
}

// These views own no input copies; their protected source retains destruction.
impl ZeroizeOnDrop for UnverifiedIdentifierListReference<'_> {}
impl ZeroizeOnDrop for UnverifiedStatusListReference<'_> {}

impl core::fmt::Debug for UnverifiedIdentifierListReference<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedIdentifierListReference(REDACTED)")
    }
}
impl core::fmt::Debug for UnverifiedStatusListReference<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedStatusListReference(REDACTED)")
    }
}
