// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Caller context comparisons remain distinct from authenticated-document outcomes.

#[path = "support/create_mso.rs"]
mod support;
use mdoc_core::{
    BorrowedDocumentType, DocumentType, ErrorReason, IsoEncodingProfile, MsoDocumentContext,
    MsoErrorReason, ProtocolVersion, ReaderError, UnverifiedMso, VersionErrorReason,
    match_mso_document_context,
};
use static_assertions::assert_not_impl_any;
use support::{TestError, mso};
assert_not_impl_any!(MsoDocumentContext<'static>:Clone,Copy,core::fmt::Display);
assert_not_impl_any!(BorrowedDocumentType<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn receipt_retains_exact_mso_document_owner_and_response_text() -> Result<(), TestError> {
    let input = mso("1.77", "SHA-256", &[0; 32], "doc", None, None)?;
    let view = UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let expected = DocumentType::new("doc")?;
    let version = ProtocolVersion::parse("1.999")?;
    let receipt = match_mso_document_context(&view, &expected, version)?;
    assert!(core::ptr::eq(receipt.mso(), &view));
    assert!(core::ptr::eq(receipt.expected_document_type(), &expected));
    assert_eq!(
        receipt.response_version().as_str().as_ptr(),
        version.as_str().as_ptr()
    );
    assert_eq!(
        expected.as_borrowed().as_str().as_ptr(),
        expected.as_str().as_ptr()
    );
    assert_eq!(format!("{receipt:?}"), "MsoDocumentContext(REDACTED)");
    assert_eq!(
        format!("{:?}", view.document_type()),
        "BorrowedDocumentType(REDACTED)"
    );
    Ok(())
}

#[test]
fn exact_document_text_prevents_namespace_or_normalization_fallback() -> Result<(), TestError> {
    let input = mso("1.0", "SHA-256", &[0; 32], "org.é", None, None)?;
    let view = UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    for text in ["org.e\u{301}", "ORG.é", "org.é.extra"] {
        let expected = DocumentType::new(text)?;
        assert_eq!(
            match_mso_document_context(&view, &expected, ProtocolVersion::parse("1.0")?)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Mso(MsoErrorReason::DocumentTypeMismatch))
        );
    }
    Ok(())
}

#[test]
fn unknown_minor_versions_are_accepted_and_major_failures_are_explicit() -> Result<(), TestError> {
    let expected = DocumentType::new("doc")?;
    for (version, response, reason) in [
        ("1.99", "1.0", None),
        ("1.0", "1.99", None),
        ("2.0", "1.0", Some(VersionErrorReason::MajorExceedsContext)),
        ("1.0", "0.0", Some(VersionErrorReason::MajorExceedsContext)),
        ("0.1", "1.0", Some(VersionErrorReason::UnsupportedMajor)),
        ("1.0", "2.0", Some(VersionErrorReason::UnsupportedMajor)),
        ("2.0", "2.0", Some(VersionErrorReason::UnsupportedMajor)),
    ] {
        let input = mso(version, "SHA-256", &[0; 32], "doc", None, None)?;
        let view = UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
        assert_eq!(
            match_mso_document_context(&view, &expected, ProtocolVersion::parse(response)?)
                .err()
                .map(ReaderError::reason),
            reason.map(ErrorReason::Version)
        );
    }
    Ok(())
}

#[test]
fn borrowed_document_identifier_limits_and_mso_version_syntax_are_checked() -> Result<(), TestError>
{
    for (doc, reason) in [
        (String::new(), Some(ErrorReason::EmptyIdentifier)),
        ("d".repeat(255), None),
        ("d".repeat(256), Some(ErrorReason::IdentifierTooLong)),
    ] {
        let input = mso("1.0", "SHA-256", &[0; 32], &doc, None, None)?;
        assert_eq!(
            UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason
        );
    }
    let input = mso("1.x", "SHA-256", &[0; 32], "doc", None, None)?;
    assert_eq!(
        UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Version(VersionErrorReason::InvalidSyntax))
    );
    Ok(())
}
