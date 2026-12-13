// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, ItemChildren, MajorType};

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    BorrowedNamespace, DigestId, ElementIdentifier, IsoEncodingProfile,
    IssuerNamespacesErrorReason, IssuerSignedItemBytes, MAX_ISSUER_NAMESPACES_ENCODED_BYTES,
    ReaderError, WireErrorReason,
};

/// One checked namespace and its exact original issuer-item array.
///
/// Constructed only by a checked collection. Names, order and item wrappers
/// remain borrowed; no MSO membership or issuer-authentication claim is made.
///
/// Namespace views also remain tied to the protected byte owner:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, IssuerNameSpaces, IssuerNamespace, Namespace, ReaderError,
///     SensitiveBytes,
/// };
/// fn invalid_namespace() -> Result<Option<IssuerNamespace<'static>>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     let collection =
///         IssuerNameSpaces::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)?;
///     collection.find_namespace(&Namespace::new("n")?)
/// }
/// ```
pub struct IssuerNamespace<'a> {
    pub(crate) name: BorrowedNamespace<'a>,
    pub(crate) items: Item<'a>,
    pub(crate) item_count: usize,
    pub(crate) profile: IsoEncodingProfile,
}

impl<'a> IssuerNamespace<'a> {
    /// Borrow the exact namespace identifier.
    #[must_use]
    pub const fn name(&self) -> &BorrowedNamespace<'a> {
        &self.name
    }

    /// Borrow the received item array, including its original header.
    #[must_use]
    pub fn as_encoded_items(&self) -> &'a [u8] {
        self.items.frame().received_bytes()
    }

    /// Return the checked namespace-local item count.
    #[must_use]
    pub const fn item_count(&self) -> usize {
        self.item_count
    }

    /// Iterate checked issuer items in original array order without allocation.
    ///
    /// # Errors
    /// Returns a fixed provider-contract failure if a checked receipt is unavailable.
    pub fn items(&self) -> Result<IssuerNamespaceItems<'a>, ReaderError> {
        Ok(IssuerNamespaceItems {
            children: self.items.children().map_err(map_codec_error)?,
            profile: self.profile,
        })
    }

    /// Find an exact element name within this namespace; absence is not false.
    ///
    /// # Errors
    /// Returns fixed provider/schema failures; immutable input prevents ambiguity
    /// or a changed digest ID after the collection's initial validation.
    pub fn find_element(
        &self,
        identifier: &ElementIdentifier,
    ) -> Result<Option<IssuerSignedItemBytes<'a>>, ReaderError> {
        for item in self.items()? {
            let item = item?;
            if item.element_identifier().as_str() == identifier.as_str() {
                return Ok(Some(item));
            }
        }
        Ok(None)
    }

    /// Find an ISO-range digest ID only within this exact namespace.
    ///
    /// # Errors
    /// Returns a fixed range failure for an invalid search ID or provider/schema
    /// failures. A digest ID from another namespace never supplies a fallback.
    pub fn find_digest(
        &self,
        digest_id: &DigestId,
    ) -> Result<Option<IssuerSignedItemBytes<'a>>, ReaderError> {
        digest_id.ensure_iso_range()?;
        for item in self.items()? {
            let item = item?;
            if item.digest_id().value() == digest_id.value() {
                return Ok(Some(item));
            }
        }
        Ok(None)
    }
}

/// Fallible original-order issuer-item iterator borrowing its protected input.
pub struct IssuerNamespaceItems<'a> {
    children: ItemChildren<'a>,
    profile: IsoEncodingProfile,
}

impl<'a> Iterator for IssuerNamespaceItems<'a> {
    type Item = Result<IssuerSignedItemBytes<'a>, ReaderError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|item| {
            let item = item.map_err(map_codec_error)?;
            let parsed = IssuerSignedItemBytes::parse::<MAX_ISSUER_NAMESPACES_ENCODED_BYTES>(
                item.frame().received_bytes(),
                self.profile,
            )?;
            parsed.digest_id().ensure_iso_range()?;
            Ok(parsed)
        })
    }
}

/// Fallible original-order namespace iterator borrowing its protected input.
pub struct IssuerNamespacesIter<'a> {
    pub(crate) children: ItemChildren<'a>,
    pub(crate) profile: IsoEncodingProfile,
}

impl<'a> Iterator for IssuerNamespacesIter<'a> {
    type Item = Result<IssuerNamespace<'a>, ReaderError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|key| {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| IssuerNamespacesErrorReason::ExpectedTextKey)?;
            let items = self
                .children
                .next()
                .ok_or(WireErrorReason::ProviderContract)?;
            let items = items.map_err(map_codec_error)?;
            if items.frame().header().major_type() != MajorType::Array {
                return Err(IssuerNamespacesErrorReason::ExpectedArray.into());
            }
            let count = items
                .frame()
                .header()
                .argument()
                .ok_or(WireErrorReason::ProviderContract)?;
            Ok(IssuerNamespace {
                name: BorrowedNamespace::new(name)?,
                items,
                item_count: usize::try_from(count).map_err(|_| WireErrorReason::ResourceLimit)?,
                profile: self.profile,
            })
        })
    }
}

impl core::fmt::Debug for IssuerNamespace<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("IssuerNamespace(REDACTED)")
    }
}
