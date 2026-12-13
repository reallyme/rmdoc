// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, ItemChildren, MajorType};
use zeroize::ZeroizeOnDrop;

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    BorrowedElementIdentifier, BorrowedNamespace, DeviceNamespacesErrorReason, ElementIdentifier,
    ReaderError, WireErrorReason,
};

/// One exact borrowed device element, without authorization or authentication proof.
pub struct DeviceSignedElement<'a> {
    identifier: BorrowedElementIdentifier<'a>,
    value: Item<'a>,
}

// Codec receipts clear owned scalar header metadata on drop. The value bytes
// and identifier remain borrowed and are destroyed only by their original owner.
impl ZeroizeOnDrop for DeviceSignedElement<'_> {}

impl<'a> DeviceSignedElement<'a> {
    /// Borrow the exact original element identifier.
    #[must_use]
    pub const fn identifier(&self) -> &BorrowedElementIdentifier<'a> {
        &self.identifier
    }

    /// Borrow the complete original value encoding, including any tag or map order.
    #[must_use]
    pub fn value_cbor(&self) -> &'a [u8] {
        self.value.frame().received_bytes()
    }
}

/// One checked namespace and its original nonempty device-element map.
///
/// Input bytes retain their original owner. A temporary collection can be dropped
/// while its views remain in use, but the protected received bytes must stay alive.
///
/// An element iterator cannot escape the protected byte owner:
/// ```compile_fail
/// use mdoc_core::{
///     DeviceElementsIter, DeviceNameSpacesBytes, IsoEncodingProfile, Namespace, ReaderError,
///     SensitiveBytes,
/// };
/// fn invalid_elements() -> Result<Option<DeviceElementsIter<'static>>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     let view =
///         DeviceNameSpacesBytes::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)?;
///     view.find_namespace(&Namespace::new("n")?)?
///         .map(|ns| ns.elements())
///         .transpose()
/// }
/// ```
pub struct DeviceNamespace<'a> {
    pub(crate) name: BorrowedNamespace<'a>,
    pub(crate) elements: Item<'a>,
    pub(crate) element_count: usize,
}

impl<'a> DeviceNamespace<'a> {
    /// Borrow the exact namespace text without profile inference.
    #[must_use]
    pub const fn name(&self) -> &BorrowedNamespace<'a> {
        &self.name
    }

    /// Borrow the original complete element-map encoding.
    #[must_use]
    pub fn as_encoded_elements(&self) -> &'a [u8] {
        self.elements.frame().received_bytes()
    }

    /// Return the checked namespace-local element count.
    #[must_use]
    pub const fn element_count(&self) -> usize {
        self.element_count
    }

    /// Iterate original-order elements without copying identifying data.
    ///
    /// # Errors
    /// Returns a fixed provider-contract failure if a checked receipt is unavailable.
    pub fn elements(&self) -> Result<DeviceElementsIter<'a>, ReaderError> {
        Ok(DeviceElementsIter {
            children: self.elements.children().map_err(map_codec_error)?,
        })
    }

    /// Find an exactly matching name in this namespace; null and false are present.
    ///
    /// # Errors
    /// Returns fixed provider/schema reasons without including the search key.
    pub fn find_element(
        &self,
        identifier: &ElementIdentifier,
    ) -> Result<Option<DeviceSignedElement<'a>>, ReaderError> {
        for element in self.elements()? {
            let element = element?;
            if element.identifier().as_str() == identifier.as_str() {
                return Ok(Some(element));
            }
        }
        Ok(None)
    }
}

/// Fallible original-order device elements borrowing the received owner.
pub struct DeviceElementsIter<'a> {
    children: ItemChildren<'a>,
}

impl<'a> Iterator for DeviceElementsIter<'a> {
    type Item = Result<DeviceSignedElement<'a>, ReaderError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|key| {
            let key = key.map_err(map_codec_error)?;
            let identifier = key
                .frame()
                .as_text()
                .map_err(|_| DeviceNamespacesErrorReason::ExpectedElementKey)?;
            let value = self
                .children
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            Ok(DeviceSignedElement {
                identifier: BorrowedElementIdentifier::new(identifier)?,
                value,
            })
        })
    }
}

/// Fallible original-order device namespaces borrowing the received owner.
pub struct DeviceNamespacesIter<'a> {
    pub(crate) children: ItemChildren<'a>,
}

impl<'a> Iterator for DeviceNamespacesIter<'a> {
    type Item = Result<DeviceNamespace<'a>, ReaderError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|key| {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| DeviceNamespacesErrorReason::ExpectedNamespaceKey)?;
            let elements = self
                .children
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            let header = elements.frame().header();
            if header.major_type() != MajorType::Map {
                return Err(DeviceNamespacesErrorReason::ExpectedElementMap.into());
            }
            let count = header.argument().ok_or(WireErrorReason::ProviderContract)?;
            Ok(DeviceNamespace {
                name: BorrowedNamespace::new(name)?,
                elements,
                element_count: usize::try_from(count)
                    .map_err(|_| DeviceNamespacesErrorReason::TooManyElements)?,
            })
        })
    }
}

impl core::fmt::Debug for DeviceSignedElement<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DeviceSignedElement(REDACTED)")
    }
}

impl core::fmt::Debug for DeviceNamespace<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DeviceNamespace(REDACTED)")
    }
}
