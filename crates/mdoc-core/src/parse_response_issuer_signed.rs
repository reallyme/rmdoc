// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    IsoEncodingProfile, IssuerNameSpaces, ReaderError, ResponseField, ResponseWireErrorReason,
    WireErrorReason,
};
use codec_cbor::general::{Item, MajorType};

/// Exact issuer container with parsed item namespaces and an unverified COSE array.
///
/// 2021 8.3.2.1.2.2 / DIS 10.3.3 require issuerAuth and allow absent
/// issuer namespaces. This model checks the array envelope and retains its
/// original bytes. Downstream COSE verification uses those bytes to preserve
/// the protected headers and payload that the issuer signed.
pub struct UnverifiedResponseIssuerSigned<'a> {
    encoded: &'a [u8],
    auth: &'a [u8],
    namespaces: Option<IssuerNameSpaces<'a>>,
}
impl<'a> UnverifiedResponseIssuerSigned<'a> {
    pub(crate) fn from_validated_item<const MAX: usize>(
        model: Item<'a>,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        if model.frame().header().major_type() != MajorType::Map {
            return Err(ResponseWireErrorReason::ExpectedMap(ResponseField::IssuerSigned).into());
        }
        let mut fields = model.children().map_err(map_codec_error)?;
        let mut auth = None;
        let mut namespaces = None;
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| ResponseWireErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match name {
                "issuerAuth" => {
                    if value.frame().header().major_type() != MajorType::Array {
                        return Err(ResponseWireErrorReason::ExpectedArray(
                            ResponseField::IssuerAuth,
                        )
                        .into());
                    }
                    auth = Some(value.frame().received_bytes());
                }
                "nameSpaces" => {
                    namespaces = Some(IssuerNameSpaces::parse::<MAX>(
                        value.frame().received_bytes(),
                        profile,
                    )?)
                }
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => {
                    return Err(ResponseWireErrorReason::UnexpectedField(
                        ResponseField::IssuerSigned,
                    )
                    .into());
                }
            }
        }
        Ok(Self {
            encoded: model.frame().received_bytes(),
            auth: auth.ok_or(ResponseWireErrorReason::MissingField(
                ResponseField::IssuerAuth,
            ))?,
            namespaces,
        })
    }
    /// Borrow the complete original issuer container.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Borrow opaque unverified issuerAuth array bytes, not a verified Sign1.
    #[must_use]
    pub const fn unverified_issuer_auth_cbor(&self) -> &'a [u8] {
        self.auth
    }
    /// Borrow optional parsed issuer namespaces, retaining explicit absence.
    #[must_use]
    pub const fn namespaces(&self) -> Option<&IssuerNameSpaces<'a>> {
        self.namespaces.as_ref()
    }
}
impl core::fmt::Debug for UnverifiedResponseIssuerSigned<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedResponseIssuerSigned(REDACTED)")
    }
}
