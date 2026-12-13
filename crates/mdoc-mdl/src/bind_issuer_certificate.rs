// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::match_issuer_subject::{
    SubjectClaimBindings, ensure_issuer_only_iso_sources, match_disclosed_subject,
};
use crate::{
    IssuerSubjectClaimStatus, MdlDocument, MdlIssuerSubject, ProfileError, ProfileErrorReason,
};
use mdoc_trust::{
    MdlDocumentSignerFields, MdlIssuerCertificateProfile, SsiIssuerTrustContext,
    verify_mdl_issuer_certificate_profile,
};
use mdoc_verifier::SsiMsoContentBindings;
use zeroize::ZeroizeOnDrop;

/// Actual authenticated mDL disclosures related to the actual selected DS subject.
/// The protected subject is certificate-derived; no registry/effective jurisdiction,
/// program qualification or legal acceptance is invented from disclosed claims.
/// The composed IACA/signer profile, exact MSO/item integrity and subject links
/// remain separate from issuer qualification and device/session proof.
pub struct MdlIssuerCertificateBinding<'a> {
    mdl: &'a MdlDocument<'a>,
    content: &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
    certificate_profile: MdlIssuerCertificateProfile<'a>,
    subject: MdlIssuerSubject,
    claims: SubjectClaimBindings,
}
// Owned subject data and assessment metadata both have protected drop owners.
impl ZeroizeOnDrop for MdlIssuerCertificateBinding<'_> {}

impl<'a> MdlIssuerCertificateBinding<'a> {
    /// Borrow the exact typed mDL view whose issuer disclosures were checked.
    #[must_use]
    pub const fn mdl(&self) -> &'a MdlDocument<'a> {
        self.mdl
    }
    /// Borrow the exact authenticated payload/item/key-grant composition.
    #[must_use]
    pub const fn authenticated_content(
        &self,
    ) -> &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext> {
        self.content
    }
    /// Borrow the actual certificate's supported-field receipt.
    #[must_use]
    pub const fn signer_fields(&self) -> &MdlDocumentSignerFields<'a> {
        self.certificate_profile.signer()
    }
    /// Borrow the selected IACA, signer and original-field composition.
    #[must_use]
    pub const fn certificate_profile(&self) -> &MdlIssuerCertificateProfile<'a> {
        &self.certificate_profile
    }
    /// Borrow protected certificate subject metadata, without registry qualification.
    #[must_use]
    pub const fn subject(&self) -> &MdlIssuerSubject {
        &self.subject
    }
    /// Report whether the country was disclosed and actually matched.
    #[must_use]
    pub const fn country_binding(&self) -> IssuerSubjectClaimStatus {
        self.claims.country
    }
    /// Report exact jurisdiction matching separately from country-prefix-only scope.
    #[must_use]
    pub const fn jurisdiction_binding(&self) -> IssuerSubjectClaimStatus {
        self.claims.jurisdiction
    }
}
impl core::fmt::Debug for MdlIssuerCertificateBinding<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlIssuerCertificateBinding(REDACTED)")
    }
}

/// Bind authenticated issuer disclosures to the selected real signer certificate.
/// Reuse exact MSO/item authentication and the composed IACA/signer profile;
/// require the actual same response document object, not a byte-equal replacement.
/// Subject values come only from that unchanged selected SSI path. Source matching
/// reuses the same issuer-only rules as the existing mDL profile policy.
///
/// No effective jurisdiction, assigned issuer authority, credential administrative
/// status, holder/device proof or reader acceptance is implied.
/// An issuer grant for a device namespace does not authenticate its attributes.
///
/// ```compile_fail
/// use mdoc_mdl::{
///     MdlDocument, MdlIssuerCertificateBinding, ProfileError, bind_mdl_issuer_certificate,
/// };
/// use mdoc_trust::SsiIssuerTrustContext;
/// use mdoc_verifier::SsiMsoContentBindings;
/// fn invalid<'a>(
///     mdl: MdlDocument<'a>,
///     content: &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
/// ) -> Result<MdlIssuerCertificateBinding<'a>, ProfileError> {
///     bind_mdl_issuer_certificate(&mdl, content)
/// }
/// ```
/// # Errors
/// Return fixed actual-source, supported certificate, protected subject, device
/// authentication requirement or disclosed country/jurisdiction mismatch reasons.
pub fn bind_mdl_issuer_certificate<'a>(
    mdl: &'a MdlDocument<'a>,
    content: &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
) -> Result<MdlIssuerCertificateBinding<'a>, ProfileError> {
    let issuer = content.authenticated_mso().owner().issuer();
    if !core::ptr::eq(mdl.document(), issuer.input().document()) {
        return Err(ProfileErrorReason::ContextMismatch.into());
    }
    let certificate_profile = verify_mdl_issuer_certificate_profile(
        issuer.context(),
        mdl.document().response().encoding_profile(),
    )?;
    let fields = certificate_profile.signer();
    ensure_issuer_only_iso_sources(mdl)?;
    let subject =
        MdlIssuerSubject::new(fields.country()?, fields.certificate_jurisdiction()?, None)?;
    let claims = match_disclosed_subject(mdl, &subject)?;
    Ok(MdlIssuerCertificateBinding {
        mdl,
        content,
        certificate_profile,
        subject,
        claims,
    })
}
