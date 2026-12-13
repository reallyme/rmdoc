// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    BorrowedElementIdentifier, BorrowedNamespace, DataHandlingErrorCode, ElementIdentifier,
    ReaderError, ResponseErrorReason, WireErrorReason,
};
use codec_cbor::general::{Item, ItemChildren, MajorType};
use zeroize::ZeroizeOnDrop;

/// Exact namespace-qualified element error reports, without an acceptance result.
pub struct ElementErrorNamespace<'a> {
    name: BorrowedNamespace<'a>,
    map: Item<'a>,
    count: usize,
}
impl<'a> ElementErrorNamespace<'a> {
    /// Borrow the original namespace identifier without normalization.
    #[must_use]
    pub const fn name(&self) -> &BorrowedNamespace<'a> {
        &self.name
    }
    /// Borrow the exact element/code map encoding.
    #[must_use]
    pub fn as_encoded_errors(&self) -> &'a [u8] {
        self.map.frame().received_bytes()
    }
    /// Return the bounded namespace-local report count.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.count
    }
    /// Iterate original-order reported element/code pairs.
    ///
    /// # Errors
    /// Returns a fixed shared-receipt failure.
    pub fn entries(&self) -> Result<ElementErrorEntries<'a>, ReaderError> {
        Ok(ElementErrorEntries {
            children: self.map.children().map_err(map_codec_error)?,
        })
    }
    /// Find one exact element name; absent reports are distinct from code zero.
    ///
    /// # Errors
    /// Returns fixed shared-receipt/schema reasons without including the search key.
    pub fn find_error(
        &self,
        element: &ElementIdentifier,
    ) -> Result<Option<DataHandlingErrorCode<'a>>, ReaderError> {
        for entry in self.entries()? {
            let entry = entry?;
            if entry.identifier.as_str() == element.as_str() {
                return Ok(Some(entry.code));
            }
        }
        Ok(None)
    }
}

/// One exact element identifier and protected peer-reported code.
pub struct ElementErrorEntry<'a> {
    identifier: BorrowedElementIdentifier<'a>,
    code: DataHandlingErrorCode<'a>,
}
impl<'a> ElementErrorEntry<'a> {
    /// Borrow the original element identifier.
    #[must_use]
    pub const fn identifier(&self) -> &BorrowedElementIdentifier<'a> {
        &self.identifier
    }
    /// Borrow the protected full-domain code; this is never a verified outcome.
    #[must_use]
    pub const fn code(&self) -> &DataHandlingErrorCode<'a> {
        &self.code
    }
}
impl ZeroizeOnDrop for ElementErrorEntry<'_> {}

/// Fallible original-order element error reports.
pub struct ElementErrorEntries<'a> {
    children: ItemChildren<'a>,
}
impl<'a> Iterator for ElementErrorEntries<'a> {
    type Item = Result<ElementErrorEntry<'a>, ReaderError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|label| {
            let label = label.map_err(map_codec_error)?;
            let identifier = label
                .frame()
                .as_text()
                .map_err(|_| ResponseErrorReason::ExpectedElementText)?;
            let value = self
                .children
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            Ok(ElementErrorEntry {
                identifier: BorrowedElementIdentifier::new(identifier)?,
                code: DataHandlingErrorCode::from_item(&value)?,
            })
        })
    }
}
/// Fallible original-order namespaces in a peer element-error map.
pub struct ElementErrorNamespaces<'a> {
    pub(crate) children: ItemChildren<'a>,
}
impl<'a> Iterator for ElementErrorNamespaces<'a> {
    type Item = Result<ElementErrorNamespace<'a>, ReaderError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.children.next().map(|label| {
            let label = label.map_err(map_codec_error)?;
            let name = label
                .frame()
                .as_text()
                .map_err(|_| ResponseErrorReason::ExpectedNamespaceText)?;
            let map = self
                .children
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            let header = map.frame().header();
            if header.major_type() != MajorType::Map {
                return Err(ResponseErrorReason::ExpectedErrorItemsMap.into());
            }
            let count =
                usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
                    .map_err(|_| ResponseErrorReason::TooManyElements)?;
            Ok(ElementErrorNamespace {
                name: BorrowedNamespace::new(name)?,
                map,
                count,
            })
        })
    }
}
impl core::fmt::Debug for ElementErrorNamespace<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ElementErrorNamespace(REDACTED)")
    }
}
impl core::fmt::Debug for ElementErrorEntry<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ElementErrorEntry(REDACTED)")
    }
}
