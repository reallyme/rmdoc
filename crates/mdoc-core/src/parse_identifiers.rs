// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ErrorReason, ReaderError};

/// Local hardening limit in UTF-8 bytes, not a standards-defined character limit.
pub const MAX_IDENTIFIER_BYTES: usize = 255;

#[derive(Zeroize, ZeroizeOnDrop)]
struct Identifier {
    value: Zeroizing<String>,
}

impl Identifier {
    fn copy_from(value: &str) -> Result<Self, ReaderError> {
        validate_identifier(value)?;
        let mut owned = Zeroizing::new(String::new());
        owned
            .try_reserve_exact(value.len())
            .map_err(|_| ReaderError::new(ErrorReason::AllocationFailed))?;
        // The shared boundary preserves UTF-8 exactly. Normalization or a
        // profile-specific grammar would change identifier equality and belongs
        // in explicit profile validation rather than this generic owner.
        owned.push_str(value);
        Ok(Self { value: owned })
    }
}

fn validate_identifier(value: &str) -> Result<(), ReaderError> {
    if value.is_empty() {
        return Err(ErrorReason::EmptyIdentifier.into());
    }
    if value.len() > MAX_IDENTIFIER_BYTES {
        return Err(ErrorReason::IdentifierTooLong.into());
    }
    Ok(())
}

/// Exact borrowed element identifier, with the same local bounds as its owner type.
///
/// Input protection and destruction remain with the original owner. No normalization,
/// profile membership or identifying-data copy is performed.
pub struct BorrowedElementIdentifier<'a> {
    value: &'a str,
}

impl<'a> BorrowedElementIdentifier<'a> {
    pub(crate) fn new(value: &'a str) -> Result<Self, ReaderError> {
        validate_identifier(value)?;
        Ok(Self { value })
    }

    /// Borrow the exact original UTF-8 identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.value
    }
}

impl core::fmt::Debug for BorrowedElementIdentifier<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("BorrowedElementIdentifier(REDACTED)")
    }
}

/// Exact borrowed namespace with local identifier bounds and no profile inference.
pub struct BorrowedNamespace<'a> {
    value: &'a str,
}

impl<'a> BorrowedNamespace<'a> {
    pub(crate) fn new(value: &'a str) -> Result<Self, ReaderError> {
        validate_identifier(value)?;
        Ok(Self { value })
    }

    /// Borrow the original UTF-8 namespace without normalization or copying.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.value
    }
}

impl core::fmt::Debug for BorrowedNamespace<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("BorrowedNamespace(REDACTED)")
    }
}

/// Exact bounded borrowed document type, without profile or authenticity claims.
///
/// Protection and destruction remain with the original received/identifier owner.
pub struct BorrowedDocumentType<'a> {
    value: &'a str,
}
impl<'a> BorrowedDocumentType<'a> {
    pub(crate) fn new(value: &'a str) -> Result<Self, ReaderError> {
        validate_identifier(value)?;
        Ok(Self { value })
    }
    /// Borrow original document text without normalization or copying.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.value
    }
}
impl core::fmt::Debug for BorrowedDocumentType<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BorrowedDocumentType(REDACTED)")
    }
}

/// An owned document-type identifier, distinct from a namespace or element.
///
/// The owner zeroizes even if an untrusted sender embeds identifying text.
/// This validates local byte bounds, not membership in a supported profile.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DocumentType {
    identifier: Identifier,
}

impl DocumentType {
    /// Borrow this protected identifier without copying its text.
    #[must_use]
    pub fn as_borrowed(&self) -> BorrowedDocumentType<'_> {
        BorrowedDocumentType {
            value: self.as_str(),
        }
    }

    /// Preserve a nonempty document type without Unicode normalization.
    ///
    /// # Errors
    /// Returns an empty/oversized identifier reason or allocation failure.
    pub fn new(value: &str) -> Result<Self, ReaderError> {
        Ok(Self {
            identifier: Identifier::copy_from(value)?,
        })
    }

    /// Borrow the exact UTF-8 document-type identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.identifier.value.as_str()
    }
}

/// An owned namespace identifier, distinct from a document type or element.
///
/// The owner zeroizes and does not infer an ISO, AAMVA, or regional profile.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Namespace {
    identifier: Identifier,
}

impl Namespace {
    /// Borrow this validated namespace without copying its protected text.
    #[must_use]
    pub fn as_borrowed(&self) -> BorrowedNamespace<'_> {
        BorrowedNamespace {
            value: self.as_str(),
        }
    }

    /// Preserve a nonempty namespace without Unicode normalization.
    ///
    /// # Errors
    /// Returns an empty/oversized identifier reason or allocation failure.
    pub fn new(value: &str) -> Result<Self, ReaderError> {
        Ok(Self {
            identifier: Identifier::copy_from(value)?,
        })
    }

    /// Borrow the exact UTF-8 namespace identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.identifier.value.as_str()
    }
}

/// An owned data-element identifier, distinct from a document type or namespace.
///
/// The owner zeroizes and does not interpret the element's value or disclosure.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ElementIdentifier {
    identifier: Identifier,
}

impl ElementIdentifier {
    /// Preserve a nonempty element identifier without Unicode normalization.
    ///
    /// # Errors
    /// Returns an empty/oversized identifier reason or allocation failure.
    pub fn new(value: &str) -> Result<Self, ReaderError> {
        Ok(Self {
            identifier: Identifier::copy_from(value)?,
        })
    }

    /// Borrow the exact UTF-8 data-element identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.identifier.value.as_str()
    }
}
