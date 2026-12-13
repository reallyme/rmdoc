// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    CertificateDetailsError, CertificateDetailsErrorReason as Reason, MdlDocumentSignerFields,
    ReaderCaServiceContext, ReaderCaServiceProvider, ReaderIssuingAuthorityKind,
    ResolvedReaderCredential,
};
use ssi_x509::projections::{CertificateProjections, project_certificate};
use zeroize::ZeroizeOnDrop;

/// Additional original subject/contact/CRL checks tied to the actual signer proof.
/// Full IACA/AIA/provisioning, URI/mailbox semantics, MSO/device proof and reader
/// acceptance remain separate; this receipt does not certify complete Annex B.
pub struct MdlDocumentSignerDetails<'a> {
    fields: &'a MdlDocumentSignerFields<'a>,
    view: CertificateProjections<'a>,
}
// Original bytes remain borrowed from the protected certificate. Any decoded
// Unicode text is owned and cleared by the shared ProtectedNameText destructor.
impl ZeroizeOnDrop for MdlDocumentSignerDetails<'_> {}
impl MdlDocumentSignerDetails<'_> {
    /// Borrow the exact supported-field receipt, never a replacement certificate.
    #[must_use]
    pub const fn fields(&self) -> &MdlDocumentSignerFields<'_> {
        self.fields
    }
    /// Borrow immutable original-DER projections under this receipt's lifetime.
    #[must_use]
    pub const fn projections(&self) -> &CertificateProjections<'_> {
        &self.view
    }
}
impl core::fmt::Debug for MdlDocumentSignerDetails<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("MdlDocumentSignerDetails(REDACTED)")
    }
}

/// Additional reader contact/CRL fields assessed under actual issuing-CA policy.
/// Conditional AIA, complete CA profiles and reader signatures are separate.
pub struct ReaderCertificateDetails<'a> {
    credential: &'a ResolvedReaderCredential,
    _provider: &'a dyn ReaderCaServiceProvider,
    view: CertificateProjections<'a>,
}
impl ZeroizeOnDrop for ReaderCertificateDetails<'_> {}
impl ReaderCertificateDetails<'_> {
    /// Borrow the actual credential whose selected leaf and issuer were assessed.
    #[must_use]
    pub const fn credential(&self) -> &ResolvedReaderCredential {
        self.credential
    }
    /// Borrow immutable original-DER projections; decoded owned text stays protected.
    #[must_use]
    pub const fn projections(&self) -> &CertificateProjections<'_> {
        &self.view
    }
}
impl core::fmt::Debug for ReaderCertificateDetails<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ReaderCertificateDetails(REDACTED)")
    }
}

/// Assess Table B.3 original subject encodings, issuer-contact choices and CRL fields.
/// Reuse actual SSI path/status and supported-field proof; do not reconstruct DER.
///
/// ```compile_fail
/// use mdoc_trust::{
///     CertificateDetailsError, MdlDocumentSignerDetails, MdlDocumentSignerFields,
///     verify_mdl_document_signer_details,
/// };
/// fn invalid<'a>(
///     fields: MdlDocumentSignerFields<'a>,
/// ) -> Result<MdlDocumentSignerDetails<'a>, CertificateDetailsError> {
///     verify_mdl_document_signer_details(&fields)
/// }
/// ```
/// # Errors
/// Return fixed shared projection or certificate field reasons without input data.
pub fn verify_mdl_document_signer_details<'a>(
    fields: &'a MdlDocumentSignerFields<'a>,
) -> Result<MdlDocumentSignerDetails<'a>, CertificateDetailsError> {
    let view = verify_signer_details(&fields.certificate().der)?;
    Ok(MdlDocumentSignerDetails { fields, view })
}

pub(crate) fn verify_signer_details(
    der: &[u8],
) -> Result<CertificateProjections<'_>, CertificateDetailsError> {
    let view = project_certificate(der)?;
    crate::verify_subject_encoding::verify_signer_subject(&view)?;
    crate::verify_contact_crl::verify_contact(&view, true)?;
    crate::verify_contact_crl::verify_crl(&view)?;
    Ok(view)
}

/// Assess Table B.6 contact/CRL choices with explicit trusted IACA-issuance policy.
/// An absent IAN cannot establish that the issuing authority is not an IACA.
///
/// ```compile_fail
/// use mdoc_trust::{
///     CertificateDetailsError, ReaderCaServiceProvider, ReaderCertificateDetails,
///     ResolvedReaderCredential, verify_reader_certificate_details,
/// };
/// fn invalid<'a>(
///     credential: &'a ResolvedReaderCredential,
///     provider: Box<dyn ReaderCaServiceProvider>,
/// ) -> Result<ReaderCertificateDetails<'a>, CertificateDetailsError> {
///     verify_reader_certificate_details(credential, provider.as_ref())
/// }
/// ```
/// # Errors
/// Return fixed unassessed/provider, original projection or contact/CRL reasons.
pub fn verify_reader_certificate_details<'a>(
    credential: &'a ResolvedReaderCredential,
    provider: &'a dyn ReaderCaServiceProvider,
) -> Result<ReaderCertificateDetails<'a>, CertificateDetailsError> {
    let context = ReaderCaServiceContext::from_credential(credential)
        .map_err(|_| Reason::CredentialContext)?;
    let authority = provider
        .issuing_authority_kind(context)
        .map_err(Reason::IssuingPolicy)?;
    let required = match authority {
        ReaderIssuingAuthorityKind::Iaca => true,
        ReaderIssuingAuthorityKind::OtherReaderCa => false,
        ReaderIssuingAuthorityKind::Unknown => {
            return Err(Reason::IssuingAuthorityUnassessed.into());
        }
    };
    let context = ReaderCaServiceContext::from_credential(credential)
        .map_err(|_| Reason::CredentialContext)?;
    let view = project_certificate(&context.reader_certificate().der)?;
    crate::verify_subject_encoding::verify_reader_subject(&view)?;
    crate::verify_contact_crl::verify_contact(&view, required)?;
    crate::verify_contact_crl::verify_crl(&view)?;
    Ok(ReaderCertificateDetails {
        credential,
        _provider: provider,
        view,
    })
}
