// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    CertificateProfileError, CertificateProfileErrorReason, MdlDocumentSignerFields,
    MdlIacaCertificate, ReaderCaServiceProvider, ReaderCertificateDetails, ReaderOcspProfile,
    ResolvedReaderCredential, SsiIssuerTrustContext, verify_mdl_document_signer_fields,
    verify_mdl_iaca_certificate, verify_reader_certificate_details, verify_reader_ocsp_profile,
};
use mdoc_core::IsoEncodingProfile;
use ssi_x509::projections::CertificateProjections;
use zeroize::ZeroizeOnDrop;

/// Composed IACA and signer field evidence from one immutable selected path.
/// The direct-IACA lane preserves the existing supported algorithm boundary.
/// Issuer qualification, serial generation and link-path support remain separate.
pub struct MdlIssuerCertificateProfile<'a> {
    iaca: MdlIacaCertificate<'a>,
    signer: MdlDocumentSignerFields<'a>,
    signer_view: CertificateProjections<'a>,
}

impl ZeroizeOnDrop for MdlIssuerCertificateProfile<'_> {}

impl<'a> MdlIssuerCertificateProfile<'a> {
    /// Borrow the selected IACA and its explicitly selected ISO edition.
    #[must_use]
    pub const fn iaca(&self) -> &MdlIacaCertificate<'a> {
        &self.iaca
    }

    /// Borrow the actual signer field receipt under the same path owner.
    #[must_use]
    pub const fn signer(&self) -> &MdlDocumentSignerFields<'a> {
        &self.signer
    }

    /// Borrow checked original signer fields without normalization or re-encoding.
    #[must_use]
    pub const fn signer_projections(&self) -> &CertificateProjections<'_> {
        &self.signer_view
    }
}

impl core::fmt::Debug for MdlIssuerCertificateProfile<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("MdlIssuerCertificateProfile(REDACTED)")
    }
}

/// Assess Table B.1/B.3 together on the actual selected direct-IACA path.
/// SSI continues to own DER, path signatures, trust, status and evaluation time.
/// These field checks do not authenticate an MSO or disclosed attributes.
///
/// ```compile_fail
/// use mdoc_core::IsoEncodingProfile;
/// use mdoc_trust::{
///     CertificateProfileError, MdlIssuerCertificateProfile, SsiIssuerTrustContext,
///     verify_mdl_issuer_certificate_profile,
/// };
/// fn invalid<'a>(
///     context: SsiIssuerTrustContext,
/// ) -> Result<MdlIssuerCertificateProfile<'a>, CertificateProfileError> {
///     verify_mdl_issuer_certificate_profile(&context, IsoEncodingProfile::Iso2021)
/// }
/// ```
/// # Errors
/// Return the exact nested IACA, signer, original-field or context failure.
pub fn verify_mdl_issuer_certificate_profile(
    context: &SsiIssuerTrustContext,
    profile: IsoEncodingProfile,
) -> Result<MdlIssuerCertificateProfile<'_>, CertificateProfileError> {
    let signer = verify_mdl_document_signer_fields(context)?;
    let iaca = verify_mdl_iaca_certificate(context, profile)?;
    // Both receipts and the original view borrow this same immutable context.
    // Selecting the DER here avoids storing a view borrowed from a sibling field.
    let certificate = context
        .decision()
        .chain()
        .and_then(|chain| chain.certs.first())
        .ok_or(CertificateProfileErrorReason::ContextUnavailable)?;
    let signer_view = crate::verify_certificate_details::verify_signer_details(&certificate.der)?;
    Ok(MdlIssuerCertificateProfile {
        iaca,
        signer,
        signer_view,
    })
}

/// Composed current reader fields and conditional services under one CA policy.
/// Reader CA provisioning and holder authorization remain external decisions.
pub struct ReaderCertificateProfile<'a> {
    profile: IsoEncodingProfile,
    details: ReaderCertificateDetails<'a>,
    ocsp: ReaderOcspProfile<'a>,
}

impl ZeroizeOnDrop for ReaderCertificateProfile<'_> {}

impl ReaderCertificateProfile<'_> {
    /// Borrow the actual selected current reader credential.
    #[must_use]
    pub fn credential(&self) -> &ResolvedReaderCredential {
        self.details.credential()
    }

    /// Return the explicit encoding edition used for subsequent request signing.
    #[must_use]
    pub const fn profile(&self) -> IsoEncodingProfile {
        self.profile
    }

    /// Borrow the checked original subject, contact and CRL fields.
    #[must_use]
    pub const fn details(&self) -> &ReaderCertificateDetails<'_> {
        &self.details
    }

    /// Borrow the conditional OCSP decision from the same credential/provider.
    #[must_use]
    pub const fn ocsp(&self) -> &ReaderOcspProfile<'_> {
        &self.ocsp
    }
}

impl core::fmt::Debug for ReaderCertificateProfile<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ReaderCertificateProfile(REDACTED)")
    }
}

/// Assess original reader fields and conditional AIA policy together.
/// Table B.6 leaves the reader CA trust model to the deployment. Existing SSI
/// credential validation supplies its current path, status, key and usage checks.
///
/// ```compile_fail
/// use mdoc_core::IsoEncodingProfile;
/// use mdoc_trust::{
///     CertificateProfileError, ReaderCaServiceProvider, ReaderCertificateProfile,
///     ResolvedReaderCredential, verify_reader_certificate_profile,
/// };
/// fn invalid<'a>(
///     credential: &'a ResolvedReaderCredential,
///     provider: Box<dyn ReaderCaServiceProvider>,
/// ) -> Result<ReaderCertificateProfile<'a>, CertificateProfileError> {
///     verify_reader_certificate_profile(
///         credential,
///         provider.as_ref(),
///         IsoEncodingProfile::Iso2021,
///     )
/// }
/// ```
/// # Errors
/// Return the exact nested original-field or conditional-service failure.
pub fn verify_reader_certificate_profile<'a>(
    credential: &'a ResolvedReaderCredential,
    provider: &'a dyn ReaderCaServiceProvider,
    profile: IsoEncodingProfile,
) -> Result<ReaderCertificateProfile<'a>, CertificateProfileError> {
    let details = verify_reader_certificate_details(credential, provider)?;
    let ocsp = verify_reader_ocsp_profile(credential, provider)?;
    Ok(ReaderCertificateProfile {
        profile,
        details,
        ocsp,
    })
}
