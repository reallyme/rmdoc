// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, MajorType};

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    BorrowedElementIdentifier, BorrowedNamespace, ErrorReason, IsoEncodingProfile,
    KeyAuthorizationErrorReason, ReaderError, WireErrorReason,
};

/// Local encoded policy byte cap, not an ISO limit.
pub const MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES: usize = 262_144;
/// Local aggregate namespace grant entry cap, including repetitions, not an ISO limit.
pub const MAX_KEY_AUTHORIZATION_NAMESPACES: usize = 32;
/// Local individual-element cap per namespace, not an ISO limit.
pub const MAX_KEY_AUTHORIZATION_ELEMENTS_PER_NAMESPACE: usize = 64;
/// Local aggregate individual-element cap, including repetitions, not an ISO limit.
pub const MAX_KEY_AUTHORIZATION_ELEMENTS: usize = 256;

/// Exact parsed key-authorization policy, without an issuer-authentication claim.
///
/// 2021 9.1.2.4 / DIS 12.3.4 require a nonempty policy and disjoint
/// whole-namespace/individual-element namespace grants. Array repetitions retain
/// their original order and consume work budget; the schema does not forbid them.
/// Text remains borrowed, without normalization, copying or profile inference.
///
/// The view cannot escape its protected input owner:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, KeyAuthorizations, ReaderError, SensitiveBytes};
/// fn invalid_policy() -> Result<KeyAuthorizations<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     KeyAuthorizations::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct KeyAuthorizations<'a> {
    model: Item<'a>,
    pub(crate) whole_namespaces: Option<Item<'a>>,
    pub(crate) data_elements: Option<Item<'a>>,
    profile: IsoEncodingProfile,
    namespace_count: usize,
    element_count: usize,
}

impl<'a> KeyAuthorizations<'a> {
    /// Validate exact received policy, known grant shapes and namespace separation.
    ///
    /// Draft RFU fields stay in the original map and receive generic validation.
    /// They grant nothing; an RFU-only nonempty map has no understood permission.
    /// This does not establish that the policy belongs to an authenticated MSO.
    ///
    /// # Errors
    /// Returns fixed encoding, schema, identifier, overlap or local resource reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let model = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES),
        )?;
        let header = model.frame().header();
        if header.major_type() != MajorType::Map {
            return Err(KeyAuthorizationErrorReason::ExpectedMap.into());
        }
        if header.argument() == Some(0) {
            return Err(KeyAuthorizationErrorReason::EmptyPolicy.into());
        }
        let mut whole_namespaces = None;
        let mut data_elements = None;
        let mut fields = model.children().map_err(map_codec_error)?;
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| KeyAuthorizationErrorReason::ExpectedTextKey)?;
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match name {
                "nameSpaces" => whole_namespaces = Some(value),
                "dataElements" => data_elements = Some(value),
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => return Err(KeyAuthorizationErrorReason::UnexpectedField.into()),
            }
        }
        let whole_count = match whole_namespaces.as_ref() {
            Some(names) => validate_namespaces(names)?,
            None => 0,
        };
        let (individual_count, element_count) = match data_elements.as_ref() {
            Some(elements) => validate_data_elements(elements)?,
            None => (0, 0),
        };
        let namespace_count = whole_count
            .checked_add(individual_count)
            .ok_or(ErrorReason::LengthOverflow)?;
        if namespace_count > MAX_KEY_AUTHORIZATION_NAMESPACES {
            return Err(KeyAuthorizationErrorReason::TooManyNamespaces.into());
        }
        let result = Self {
            model,
            whole_namespaces,
            data_elements,
            profile,
            namespace_count,
            element_count,
        };
        if let Some(map) = result.data_elements.as_ref() {
            let mut fields = map.children().map_err(map_codec_error)?;
            while let Some(key) = fields.next() {
                let key = key.map_err(map_codec_error)?;
                let name = key
                    .frame()
                    .as_text()
                    .map_err(|_| KeyAuthorizationErrorReason::ExpectedNamespaceText)?;
                fields
                    .next()
                    .ok_or(WireErrorReason::ProviderContract)?
                    .map_err(map_codec_error)?;
                if result.whole_namespace_allows(name)? {
                    return Err(KeyAuthorizationErrorReason::NamespaceOverlap.into());
                }
            }
        }
        Ok(result)
    }

    /// Borrow the complete original policy, including ignored draft RFU fields.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.model.frame().received_bytes()
    }

    /// Borrow the exact optional whole-namespace array without reconstruction.
    #[must_use]
    pub fn name_spaces_cbor(&self) -> Option<&'a [u8]> {
        self.whole_namespaces
            .as_ref()
            .map(|item| item.frame().received_bytes())
    }

    /// Borrow the exact optional individual-element map without reconstruction.
    #[must_use]
    pub fn data_elements_cbor(&self) -> Option<&'a [u8]> {
        self.data_elements
            .as_ref()
            .map(|item| item.frame().received_bytes())
    }

    /// Return the bounded namespace grant entry count, including repetitions.
    #[must_use]
    pub const fn namespace_count(&self) -> usize {
        self.namespace_count
    }

    /// Return the bounded individual-element grant count, including repetitions.
    #[must_use]
    pub const fn element_count(&self) -> usize {
        self.element_count
    }

    /// Return the explicitly checked input encoding target.
    #[must_use]
    pub const fn profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}

fn validate_namespaces(item: &Item<'_>) -> Result<usize, ReaderError> {
    let header = item.frame().header();
    if header.major_type() != MajorType::Array {
        return Err(KeyAuthorizationErrorReason::ExpectedNamespaceArray.into());
    }
    let count = usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
        .map_err(|_| KeyAuthorizationErrorReason::TooManyNamespaces)?;
    if count == 0 {
        return Err(KeyAuthorizationErrorReason::EmptyNamespaceArray.into());
    }
    if count > MAX_KEY_AUTHORIZATION_NAMESPACES {
        return Err(KeyAuthorizationErrorReason::TooManyNamespaces.into());
    }
    for name in item.children().map_err(map_codec_error)? {
        let name = name.map_err(map_codec_error)?;
        BorrowedNamespace::new(
            name.frame()
                .as_text()
                .map_err(|_| KeyAuthorizationErrorReason::ExpectedNamespaceText)?,
        )?;
    }
    Ok(count)
}

fn validate_data_elements(item: &Item<'_>) -> Result<(usize, usize), ReaderError> {
    let header = item.frame().header();
    if header.major_type() != MajorType::Map {
        return Err(KeyAuthorizationErrorReason::ExpectedElementMap.into());
    }
    let count = usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
        .map_err(|_| KeyAuthorizationErrorReason::TooManyNamespaces)?;
    if count == 0 {
        return Err(KeyAuthorizationErrorReason::EmptyElementMap.into());
    }
    if count > MAX_KEY_AUTHORIZATION_NAMESPACES {
        return Err(KeyAuthorizationErrorReason::TooManyNamespaces.into());
    }
    let mut total = 0_usize;
    let mut fields = item.children().map_err(map_codec_error)?;
    while let Some(key) = fields.next() {
        let key = key.map_err(map_codec_error)?;
        BorrowedNamespace::new(
            key.frame()
                .as_text()
                .map_err(|_| KeyAuthorizationErrorReason::ExpectedNamespaceText)?,
        )?;
        let values = fields
            .next()
            .ok_or(WireErrorReason::ProviderContract)?
            .map_err(map_codec_error)?;
        let header = values.frame().header();
        if header.major_type() != MajorType::Array {
            return Err(KeyAuthorizationErrorReason::ExpectedElementArray.into());
        }
        let elements = usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
            .map_err(|_| KeyAuthorizationErrorReason::TooManyElements)?;
        if elements == 0 {
            return Err(KeyAuthorizationErrorReason::EmptyElementArray.into());
        }
        if elements > MAX_KEY_AUTHORIZATION_ELEMENTS_PER_NAMESPACE {
            return Err(KeyAuthorizationErrorReason::TooManyElements.into());
        }
        total = total
            .checked_add(elements)
            .ok_or(ErrorReason::LengthOverflow)?;
        if total > MAX_KEY_AUTHORIZATION_ELEMENTS {
            return Err(KeyAuthorizationErrorReason::TooManyTotalElements.into());
        }
        for identifier in values.children().map_err(map_codec_error)? {
            let identifier = identifier.map_err(map_codec_error)?;
            BorrowedElementIdentifier::new(
                identifier
                    .frame()
                    .as_text()
                    .map_err(|_| KeyAuthorizationErrorReason::ExpectedElementText)?,
            )?;
        }
    }
    Ok((count, total))
}

impl core::fmt::Debug for KeyAuthorizations<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KeyAuthorizations(REDACTED)")
    }
}
