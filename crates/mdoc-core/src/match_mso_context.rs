// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DocumentType, MsoErrorReason, ProtocolVersion, ReaderError, UnverifiedMso};

/// Exact MSO matched to explicit caller-supplied document/version context.
///
/// This is a context comparison, not proof that either input was authenticated or
/// extracted from a validated response. Issuer/key/time/trust verification remains
/// required. The receipt retains the actual MSO and expected-identifier owner.
///
/// The receipt cannot escape its actual parsed MSO view:
/// ```compile_fail
/// use mdoc_core::{
///     DocumentType, IsoEncodingProfile, MsoDocumentContext, ProtocolVersion, ReaderError,
///     UnverifiedMso, match_mso_document_context,
/// };
/// fn invalid_mso_context<'a>(
///     encoded: &'a [u8],
///     expected: &'a DocumentType,
///     version: ProtocolVersion<'a>,
/// ) -> Result<MsoDocumentContext<'a>, ReaderError> {
///     let mso = UnverifiedMso::parse::<1024>(encoded, IsoEncodingProfile::Iso2021)?;
///     match_mso_document_context(&mso, expected, version)
/// }
/// ```
pub struct MsoDocumentContext<'a> {
    mso: &'a UnverifiedMso<'a>,
    expected: &'a DocumentType,
    response_version: ProtocolVersion<'a>,
}
impl<'a> MsoDocumentContext<'a> {
    /// Borrow the exact MSO compared against the caller's context.
    #[must_use]
    pub const fn mso(&self) -> &'a UnverifiedMso<'a> {
        self.mso
    }
    /// Borrow the actual protected expected document identifier owner.
    #[must_use]
    pub const fn expected_document_type(&self) -> &'a DocumentType {
        self.expected
    }
    /// Borrow the original response version supplied for the major ceiling.
    #[must_use]
    pub const fn response_version(&self) -> ProtocolVersion<'a> {
        self.response_version
    }
}

/// Match exact document text and supported major versions without authenticating.
///
/// 2021 9.1.2.4 / DIS 12.3.4 require the same document identifier and
/// an MSO major no newer than the response. Unknown minor versions remain valid
/// under 2021 8.1 / DIS 8.3. No Unicode normalization or minor equality is imposed.
///
/// # Errors
/// Returns fixed version support/context or document-type mismatch reasons.
pub fn match_mso_document_context<'a>(
    mso: &'a UnverifiedMso<'a>,
    expected: &'a DocumentType,
    response_version: ProtocolVersion<'a>,
) -> Result<MsoDocumentContext<'a>, ReaderError> {
    mso.version()
        .ensure_major_not_newer_than(response_version)?;
    mso.version().ensure_supported_major()?;
    response_version.ensure_supported_major()?;
    if mso.document_type().as_str() != expected.as_str() {
        return Err(MsoErrorReason::DocumentTypeMismatch.into());
    }
    Ok(MsoDocumentContext {
        mso,
        expected,
        response_version,
    })
}
impl core::fmt::Debug for MsoDocumentContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MsoDocumentContext(REDACTED)")
    }
}
