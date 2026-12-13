// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    BorrowedDocumentType, ErrorReason, IsoEncodingProfile, MsoDigestAlgorithm, MsoErrorReason,
    MsoField, ProtocolVersion, ReaderError, Tag24Bytes, UnverifiedDeviceKeyInfo,
    UnverifiedMsoStatus, UnverifiedMsoValidityInfo, ValueDigests, WireErrorReason,
};
use codec_cbor::general::{Item, MajorType};

/// Local encoded MSO wrapper cap, not an ISO limit.
pub const MAX_MSO_ENCODED_BYTES: usize = 262_144;

/// Exact MobileSecurityObjectBytes with unverified authenticity, keys and time.
///
/// 2021 9.1.2.4 / DIS 12.3.4 bind these fields inside one tag-24 MSO
/// payload. The digest selector is taken from this envelope and applied to its
/// own map; callers cannot substitute an independent selector during parsing.
/// Key usage, timestamp semantics, optional status evidence and issuer
/// authentication remain unverified. A parsed view is never document acceptance.
///
/// The complete view cannot outlive its protected owner:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, ReaderError, SensitiveBytes, UnverifiedMso};
/// fn invalid_mso() -> Result<UnverifiedMso<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedMso::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct UnverifiedMso<'a> {
    wrapper: Tag24Bytes<'a>,
    version: ProtocolVersion<'a>,
    digests: ValueDigests<'a>,
    key: UnverifiedDeviceKeyInfo<'a>,
    document_type: BorrowedDocumentType<'a>,
    validity: UnverifiedMsoValidityInfo<'a>,
    status: Option<UnverifiedMsoStatus<'a>>,
    profile: IsoEncodingProfile,
}
impl<'a> UnverifiedMso<'a> {
    /// Parse one exact tag-24 MSO and its implemented component boundaries.
    ///
    /// Known status-reference fields receive wire validation, without validating
    /// URI/certificate semantics or consuming revocation evidence. Date envelopes do
    /// not validate calendar/profile/ordering. Authentication must precede trust.
    ///
    /// # Errors
    /// Returns fixed wrapper/CBOR, required/type, nested-component or local limits.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_ENCODED_BYTES.min(MAX_MSO_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let wrapper = Tag24Bytes::parse::<MAX_ENCODED_BYTES>(encoded)?;
        validate_model(encoded, profile, ceiling)?;
        let model = validate_model(wrapper.as_payload(), profile, ceiling)?;
        if model.frame().header().major_type() != MajorType::Map {
            return Err(MsoErrorReason::ExpectedMap(MsoField::MobileSecurityObject).into());
        }
        let mut version = None;
        let mut algorithm = None;
        let mut digests = None;
        let mut key = None;
        let mut doc_type = None;
        let mut validity = None;
        let mut status = None;
        let mut fields = model.children().map_err(map_codec_error)?;
        while let Some(label) = fields.next() {
            let label = label.map_err(map_codec_error)?;
            let name = label
                .frame()
                .as_text()
                .map_err(|_| MsoErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match name {
                "version" => {
                    version = Some(ProtocolVersion::parse(text(&value, MsoField::Version)?)?)
                }
                "digestAlgorithm" => {
                    algorithm = Some(MsoDigestAlgorithm::from_identifier(text(
                        &value,
                        MsoField::DigestAlgorithm,
                    )?)?)
                }
                "valueDigests" => digests = Some(value.frame().received_bytes()),
                "deviceKeyInfo" => {
                    key = Some(UnverifiedDeviceKeyInfo::parse::<MAX_ENCODED_BYTES>(
                        value.frame().received_bytes(),
                        profile,
                    )?)
                }
                "docType" => {
                    doc_type = Some(BorrowedDocumentType::new(text(&value, MsoField::DocType)?)?)
                }
                "validityInfo" => {
                    validity = Some(UnverifiedMsoValidityInfo::parse::<MAX_ENCODED_BYTES>(
                        value.frame().received_bytes(),
                        profile,
                    )?)
                }
                "status" if profile == IsoEncodingProfile::Edition2Draft => {
                    status = Some(UnverifiedMsoStatus::from_item(value)?);
                }
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => {
                    return Err(
                        MsoErrorReason::UnexpectedField(MsoField::MobileSecurityObject).into(),
                    );
                }
            }
        }
        let version = version.ok_or(MsoErrorReason::MissingField(MsoField::Version))?;
        let algorithm = algorithm.ok_or(MsoErrorReason::MissingField(MsoField::DigestAlgorithm))?;
        let digests = ValueDigests::parse::<MAX_ENCODED_BYTES>(
            digests.ok_or(MsoErrorReason::MissingField(MsoField::ValueDigests))?,
            algorithm,
            profile,
        )?;
        Ok(Self {
            wrapper,
            version,
            digests,
            key: key.ok_or(MsoErrorReason::MissingField(MsoField::DeviceKeyInfo))?,
            document_type: doc_type.ok_or(MsoErrorReason::MissingField(MsoField::DocType))?,
            validity: validity.ok_or(MsoErrorReason::MissingField(MsoField::ValidityInfo))?,
            status,
            profile,
        })
    }
    /// Borrow the complete original COSE payload, including tag and byte headers.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.wrapper.as_encoded()
    }
    /// Borrow the exact embedded MSO map without reconstructing its fields.
    #[must_use]
    pub const fn as_payload(&self) -> &'a [u8] {
        self.wrapper.as_payload()
    }
    /// Borrow the original version text through the bounded version view.
    #[must_use]
    pub const fn version(&self) -> ProtocolVersion<'a> {
        self.version
    }
    /// Borrow the digest map whose algorithm came from this exact envelope.
    #[must_use]
    pub const fn value_digests(&self) -> &ValueDigests<'a> {
        &self.digests
    }
    /// Borrow the unverified key and its associated authorization/metadata views.
    #[must_use]
    pub const fn device_key_info(&self) -> &UnverifiedDeviceKeyInfo<'a> {
        &self.key
    }
    /// Borrow the exact typed document identifier without normalization.
    #[must_use]
    pub const fn document_type(&self) -> &BorrowedDocumentType<'a> {
        &self.document_type
    }
    /// Borrow unverified date envelopes; no temporal ordering or validity is implied.
    #[must_use]
    pub const fn validity_info(&self) -> &UnverifiedMsoValidityInfo<'a> {
        &self.validity
    }
    /// Borrow optional unverified status metadata without a revocation decision.
    #[must_use]
    pub const fn unverified_status_cbor(&self) -> Option<&'a [u8]> {
        match self.status.as_ref() {
            Some(status) => Some(status.as_encoded()),
            None => None,
        }
    }
    /// Borrow checked status-reference wire fields, without any status decision.
    #[must_use]
    pub const fn unverified_status(&self) -> Option<&UnverifiedMsoStatus<'a>> {
        self.status.as_ref()
    }
    /// Return the explicit received encoding target.
    #[must_use]
    pub const fn encoding_profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}
fn text<'a>(item: &Item<'a>, field: MsoField) -> Result<&'a str, ReaderError> {
    item.frame()
        .as_text()
        .map_err(|_| MsoErrorReason::ExpectedText(field).into())
}
impl core::fmt::Debug for UnverifiedMso<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedMso(REDACTED)")
    }
}
