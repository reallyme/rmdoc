// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    DataHandlingErrorCode, ElementErrorNamespace, ElementErrorNamespaces, ElementIdentifier,
    ErrorReason, IsoEncodingProfile, Namespace, ReaderError, ResponseErrorReason, WireErrorReason,
};
use codec_cbor::general::{Item, MajorType};

/// Local encoded element-error collection cap, not an ISO limit.
pub const MAX_ELEMENT_ERRORS_ENCODED_BYTES: usize = 65_536;
/// Local namespace cap for element-error reports, not an ISO limit.
pub const MAX_ELEMENT_ERROR_NAMESPACES: usize = 32;
/// Local error-report cap within one namespace, not an ISO limit.
pub const MAX_ELEMENT_ERRORS_PER_NAMESPACE: usize = 64;
/// Local aggregate error-report cap, not an ISO limit.
pub const MAX_ELEMENT_ERRORS: usize = 256;

/// Exact namespace/element-qualified peer reports for unreturned data elements.
///
/// 2021 8.3.2.1.2.2 / DIS 10.3.7 require nonempty outer and inner maps.
/// Generic codec receipts reject equivalent keys and preserve all original spans.
/// No report proves document invalidity, authentication, or request association.
///
/// The view cannot escape its protected received owner:
/// ```compile_fail
/// use mdoc_core::{ElementErrors, IsoEncodingProfile, ReaderError, SensitiveBytes};
/// fn invalid_element_errors() -> Result<ElementErrors<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     ElementErrors::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct ElementErrors<'a> {
    model: Item<'a>,
    namespaces: usize,
    entries: usize,
}
impl<'a> ElementErrors<'a> {
    /// Validate every namespace, identifier/code pair and local count budget.
    ///
    /// # Errors
    /// Returns fixed CBOR, shape, identifier or local resource failures.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let model = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_ELEMENT_ERRORS_ENCODED_BYTES),
        )?;
        let header = model.frame().header();
        if header.major_type() != MajorType::Map {
            return Err(ResponseErrorReason::ExpectedElementErrorMap.into());
        }
        let namespaces =
            usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
                .map_err(|_| ResponseErrorReason::TooManyNamespaces)?;
        if namespaces == 0 {
            return Err(ResponseErrorReason::EmptyElementErrorMap.into());
        }
        if namespaces > MAX_ELEMENT_ERROR_NAMESPACES {
            return Err(ResponseErrorReason::TooManyNamespaces.into());
        }
        let mut view = Self {
            model,
            namespaces,
            entries: 0,
        };
        for namespace in view.namespaces()? {
            let namespace = namespace?;
            if namespace.entry_count() == 0 {
                return Err(ResponseErrorReason::EmptyErrorItemsMap.into());
            }
            if namespace.entry_count() > MAX_ELEMENT_ERRORS_PER_NAMESPACE {
                return Err(ResponseErrorReason::TooManyElements.into());
            }
            view.entries = view
                .entries
                .checked_add(namespace.entry_count())
                .ok_or(ErrorReason::LengthOverflow)?;
            if view.entries > MAX_ELEMENT_ERRORS {
                return Err(ResponseErrorReason::TooManyTotalElements.into());
            }
            for entry in namespace.entries()? {
                entry?;
            }
        }
        Ok(view)
    }
    /// Borrow the original complete map without sorting or reconstructing reports.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.model.frame().received_bytes()
    }
    /// Return the checked namespace count.
    #[must_use]
    pub const fn namespace_count(&self) -> usize {
        self.namespaces
    }
    /// Return the checked aggregate report count.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entries
    }
    /// Iterate exact namespace views in original order.
    ///
    /// # Errors
    /// Returns a fixed shared-receipt failure.
    pub fn namespaces(&self) -> Result<ElementErrorNamespaces<'a>, ReaderError> {
        Ok(ElementErrorNamespaces {
            children: self.model.children().map_err(map_codec_error)?,
        })
    }
    /// Find one exact namespace; no other namespace can supply a missing report.
    ///
    /// # Errors
    /// Returns fixed shared-receipt/schema failures without search-key text.
    pub fn find_namespace(
        &self,
        name: &Namespace,
    ) -> Result<Option<ElementErrorNamespace<'a>>, ReaderError> {
        for namespace in self.namespaces()? {
            let namespace = namespace?;
            if namespace.name().as_str() == name.as_str() {
                return Ok(Some(namespace));
            }
        }
        Ok(None)
    }
    /// Find an exact qualified report, preserving absent versus code zero.
    ///
    /// # Errors
    /// Returns fixed shared-receipt/schema failures without identifiers.
    pub fn find_error(
        &self,
        namespace: &Namespace,
        element: &ElementIdentifier,
    ) -> Result<Option<DataHandlingErrorCode<'a>>, ReaderError> {
        match self.find_namespace(namespace)? {
            Some(namespace) => namespace.find_error(element),
            None => Ok(None),
        }
    }
}
impl core::fmt::Debug for ElementErrors<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ElementErrors(REDACTED)")
    }
}
