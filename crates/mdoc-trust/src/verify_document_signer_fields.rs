// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_signing_certificate::{SigningCertificateProfile, supported_fields};
use crate::{
    DocumentSignerFieldsError, DocumentSignerFieldsErrorReason as Reason, IssuerCertificateScope,
    SsiIssuerTrustContext,
};
use ssi_x509::{CertificateExtensionKind, NameAttributeKind, X509Certificate};

const ISSUER_ALTERNATIVE_NAME_OID: &str = "2.5.29.18";

/// Supported Table B.3 fields borrowed from an actual selected mDL trust context.
/// This is not complete Annex B: original name tags, issuer contact values and
/// full CRL/AIA fields still need their lossless shared projections and policy.
/// It does not authenticate MSO content, a device, or a reader session.
pub struct MdlDocumentSignerFields<'a> {
    context: &'a SsiIssuerTrustContext,
    certificate: &'a X509Certificate,
}
impl MdlDocumentSignerFields<'_> {
    /// Borrow the actual path/configuration/status context, without replacing it.
    #[must_use]
    pub const fn context(&self) -> &SsiIssuerTrustContext {
        self.context
    }
    /// Borrow the selected original certificate whose supported fields passed.
    #[must_use]
    pub const fn certificate(&self) -> &X509Certificate {
        self.certificate
    }
    /// Borrow the selected certificate's unique mDL country projection.
    /// This accessor does not check original ASN.1 tags; certificate profile checks do.
    /// # Errors
    /// Returns a fixed subject reason if the sealed context violates its contract.
    pub fn country(&self) -> Result<&str, DocumentSignerFieldsError> {
        crate::evaluate_issuer_policy::attribute(
            &self.certificate.profile.subject,
            NameAttributeKind::CountryName,
        )
        .map_err(|_| Reason::SubjectRejected)?
        .ok_or_else(|| Reason::SubjectRejected.into())
    }
    /// Borrow optional exact stateOrProvinceName without deriving registry scope.
    /// # Errors
    /// Returns a fixed subject reason for inconsistent/ambiguous subject metadata.
    pub fn certificate_jurisdiction(&self) -> Result<Option<&str>, DocumentSignerFieldsError> {
        crate::evaluate_issuer_policy::attribute(
            &self.certificate.profile.subject,
            NameAttributeKind::StateOrProvinceName,
        )
        .map_err(|_| Reason::SubjectRejected.into())
    }
}
impl core::fmt::Debug for MdlDocumentSignerFields<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlDocumentSignerFields(REDACTED)")
    }
}

/// Check available document-signer fields on the actual sealed mDL trust context.
/// 2021 and edition-2 DIS B.1.4 Table B.3 select a 457-day maximum,
/// commonName, exact digitalSignature KU, critical KU/EKU, method-one SKI,
/// issuer AKI linkage, CRL distribution and issuer-contact extension presence.
/// Existing SSI services own DER, signatures, exact Name linkage, serial syntax,
/// purpose/path/time/status and key-identifier derivation. No parser is added.
/// This bounded lane requires direct issuance by the selected configured IACA;
/// indirect/IACA-link cases remain explicit unsupported profile coverage.
///
/// Apply this opt-in field check explicitly. The existing issuer authentication
/// entry point does not silently acquire additional profile acceptance semantics.
/// An authenticated issuer's `context()` can supply the same original context;
/// a context evaluated before issuerAuth is verified does not establish MSO proof.
///
/// ```compile_fail
/// use mdoc_trust::{
///     MdlDocumentSignerFields, SsiIssuerTrustContext, verify_mdl_document_signer_fields,
/// };
/// fn invalid<'a>(context: SsiIssuerTrustContext) -> Option<MdlDocumentSignerFields<'a>> {
///     verify_mdl_document_signer_fields(&context).ok()
/// }
/// ```
/// # Errors
/// Returns fixed scope/configuration/path or supported-field reasons. It never
/// classifies unknown contact contents or unprojected fields as complete conformance.
pub fn verify_mdl_document_signer_fields(
    context: &SsiIssuerTrustContext,
) -> Result<MdlDocumentSignerFields<'_>, DocumentSignerFieldsError> {
    if context.scope() != IssuerCertificateScope::MobileDrivingLicence {
        return Err(Reason::ScopeRejected.into());
    }
    if !context.configuration().policy.require_positive_leaf_serial {
        return Err(Reason::ConfigurationRejected.into());
    }
    let chain = context.decision().chain().ok_or(Reason::ProviderContract)?;
    let leaf = chain.certs.first().ok_or(Reason::ProviderContract)?;
    let issuer = chain.certs.get(1).ok_or(Reason::ProviderContract)?;
    let anchor = chain.certs.last().ok_or(Reason::ProviderContract)?;
    if !crypto_constant_time::ct_eq(&issuer.der, &anchor.der) {
        return Err(Reason::UnsupportedIacaPath.into());
    }
    supported_fields(leaf, issuer, SigningCertificateProfile::DocumentSigner)?;
    // Table B.3 always requires IAN, unlike Table B.6's conditional reader rule.
    // Extension presence is available now; contact GeneralNames are deliberately
    // not inferred from the legacy URI/name projections or subject strings.
    if !leaf.profile.extensions.iter().any(|extension| {
        matches!(&extension.kind, CertificateExtensionKind::Other(oid)
            if oid.as_str() == ISSUER_ALTERNATIVE_NAME_OID)
    }) {
        return Err(Reason::IssuerContactExtensionMissing.into());
    }
    Ok(MdlDocumentSignerFields {
        context,
        certificate: leaf,
    })
}
