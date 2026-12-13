// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Identifier type, byte-limit, and protected-ownership regressions.

use mdoc_core::{
    DocumentType, ElementIdentifier, ErrorReason, MAX_IDENTIFIER_BYTES, Namespace, ReaderError,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use zeroize::{Zeroize, ZeroizeOnDrop};

assert_impl_all!(DocumentType: Zeroize, ZeroizeOnDrop);
assert_impl_all!(Namespace: Zeroize, ZeroizeOnDrop);
assert_impl_all!(ElementIdentifier: Zeroize, ZeroizeOnDrop);
assert_not_impl_any!(DocumentType: Clone, Copy, core::fmt::Debug, core::fmt::Display);
assert_not_impl_any!(Namespace: Clone, Copy, core::fmt::Debug, core::fmt::Display);
assert_not_impl_any!(ElementIdentifier: Clone, Copy, core::fmt::Debug, core::fmt::Display);

#[test]
fn distinct_identifier_owners_preserve_exact_utf8() -> Result<(), ReaderError> {
    let original = "example.licence.é";
    let document_type = DocumentType::new(original)?;
    let namespace = Namespace::new(original)?;
    let element = ElementIdentifier::new(original)?;
    assert_eq!(document_type.as_str(), original);
    assert_eq!(namespace.as_str(), original);
    assert_eq!(element.as_str(), original);

    // The generic boundary cannot silently normalize identifiers: composed and
    // decomposed UTF-8 sequences may select different protocol map entries.
    let decomposed = DocumentType::new("example.licence.e\u{301}")?;
    assert_ne!(document_type.as_str(), decomposed.as_str());
    Ok(())
}

#[test]
fn all_identifier_kinds_reject_empty_and_oversized_input() -> Result<(), ReaderError> {
    let over_limit = MAX_IDENTIFIER_BYTES
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let oversized = "a".repeat(over_limit);
    for (input, expected) in [
        ("", ErrorReason::EmptyIdentifier),
        (oversized.as_str(), ErrorReason::IdentifierTooLong),
    ] {
        assert_eq!(
            DocumentType::new(input).err().map(ReaderError::reason),
            Some(expected)
        );
        assert_eq!(
            Namespace::new(input).err().map(ReaderError::reason),
            Some(expected)
        );
        assert_eq!(
            ElementIdentifier::new(input).err().map(ReaderError::reason),
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn identifiers_limit_bytes_instead_of_unicode_character_count() -> Result<(), ReaderError> {
    let exact = "a".repeat(MAX_IDENTIFIER_BYTES);
    assert_eq!(DocumentType::new(&exact)?.as_str(), exact);
    assert_eq!(Namespace::new(&exact)?.as_str(), exact);
    assert_eq!(ElementIdentifier::new(&exact)?.as_str(), exact);

    let multibyte = "é".repeat(MAX_IDENTIFIER_BYTES);
    assert_eq!(
        DocumentType::new(&multibyte).err().map(ReaderError::reason),
        Some(ErrorReason::IdentifierTooLong)
    );
    Ok(())
}

#[test]
fn explicit_identifier_zeroization_clears_owned_text() -> Result<(), ReaderError> {
    let mut document_type = DocumentType::new("example.document")?;
    let mut namespace = Namespace::new("example.namespace")?;
    let mut element = ElementIdentifier::new("example.element")?;
    document_type.zeroize();
    namespace.zeroize();
    element.zeroize();
    assert!(document_type.as_str().is_empty());
    assert!(namespace.as_str().is_empty());
    assert!(element.as_str().is_empty());
    Ok(())
}
