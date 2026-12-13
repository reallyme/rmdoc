// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    CertificateProfileError, CertificateProfileErrorReason as Reason,
    CertificateSignatureErrorReason, IacaProfileError, IacaProfileErrorReason as Field,
    MdlIacaCertificate,
};
use ssi_revocation::StatusChecker;
use ssi_trust::{SignatureVerifier, SignatureVerifyError};
use ssi_x509::{
    CertificateExtensionKind, CertificateVersion, MAX_X509_SERIAL_BYTES, X509Certificate,
    X509Chain, parse_cert_der,
    projections::{GeneralNameValue, project_certificate},
};
use zeroize::ZeroizeOnDrop;

const LINK_SIGNATURE_CHAIN_CERTIFICATES: usize = 2;

/// Authenticated link fields bound to the exact old and new IACA field owners.
/// This receipt never installs a root or makes an issuer-qualification decision.
pub struct IacaLinkCertificateProfile<'a> {
    old: &'a MdlIacaCertificate<'a>,
    new: &'a MdlIacaCertificate<'a>,
    certificate: X509Certificate,
}

impl ZeroizeOnDrop for IacaLinkCertificateProfile<'_> {}

impl IacaLinkCertificateProfile<'_> {
    /// Borrow the actual authenticated, protected received link certificate.
    #[must_use]
    pub const fn certificate(&self) -> &X509Certificate {
        &self.certificate
    }
    /// Borrow the old selected IACA whose key authenticated the link.
    #[must_use]
    pub const fn old_iaca(&self) -> &MdlIacaCertificate<'_> {
        self.old
    }
    /// Borrow the new selected IACA whose exact name and SPKI were bound.
    #[must_use]
    pub const fn new_iaca(&self) -> &MdlIacaCertificate<'_> {
        self.new
    }
}

impl core::fmt::Debug for IacaLinkCertificateProfile<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("IacaLinkCertificateProfile(REDACTED)")
    }
}

/// Validate 2021 / DIS B.1.3 Table B.2 under actual IACA owners.
/// Profile field checks precede injected SSI signature and mandatory status work.
/// Link validity uses the same path-signing time; status uses presentation time.
/// Matching clocks/editions are this composer's local evidence-binding contract.
/// Trust-root discovery, promotion and issuer authorization remain external.
///
/// ```compile_fail
/// use mdoc_trust::{
///     CertificateProfileError, IacaLinkCertificateProfile, MdlIacaCertificate,
///     verify_iaca_link_certificate_profile,
/// };
/// use ssi_revocation::StatusChecker;
/// use ssi_trust::SignatureVerifier;
/// fn invalid<'a>(
///     old: MdlIacaCertificate<'a>,
///     new: &'a MdlIacaCertificate<'a>,
///     der: &[u8],
///     signatures: &dyn SignatureVerifier,
///     status: &dyn StatusChecker,
/// ) -> Result<IacaLinkCertificateProfile<'a>, CertificateProfileError> {
///     verify_iaca_link_certificate_profile(&old, new, der, signatures, status)
/// }
/// ```
/// # Errors
/// Return fixed context, decoding, original-field, provider or allocation reasons.
pub fn verify_iaca_link_certificate_profile<'a>(
    old: &'a MdlIacaCertificate<'a>,
    new: &'a MdlIacaCertificate<'a>,
    received: &[u8],
    signatures: &dyn SignatureVerifier,
    status: &dyn StatusChecker,
) -> Result<IacaLinkCertificateProfile<'a>, CertificateProfileError> {
    if old.profile() != new.profile()
        || old.context().evaluated_at() != new.context().evaluated_at()
        || old.context().configuration().now != new.context().configuration().now
    {
        return Err(Reason::LinkContextMismatch.into());
    }
    let certificate = parse_cert_der(received).map_err(|_| Reason::LinkDecoding)?;
    verify_fields(old, new, &certificate).map_err(|error| Reason::Link(error.reason()))?;
    // SSI's chain signature interface owns these bounded protected copies. Each
    // certificate and the chain clear identifying data on every return path.
    let mut certs = Vec::new();
    certs
        .try_reserve_exact(LINK_SIGNATURE_CHAIN_CERTIFICATES)
        .map_err(|_| Reason::AllocationFailed)?;
    certs.push(certificate.clone());
    certs.push(old.certificate().clone());
    let chain = X509Chain { certs };
    signatures
        .verify_chain(&chain, new.context().configuration().now)
        .map_err(|error| {
            Reason::LinkSignature(match error {
                SignatureVerifyError::InvalidSignature => CertificateSignatureErrorReason::Invalid,
                SignatureVerifyError::UnsupportedAlgorithm => {
                    CertificateSignatureErrorReason::Unsupported
                }
                _ => CertificateSignatureErrorReason::Unavailable,
            })
        })?;
    status
        .check(&certificate, old.context().evaluated_at())
        .map_err(Reason::LinkStatus)?;
    Ok(IacaLinkCertificateProfile {
        old,
        new,
        certificate,
    })
}

fn verify_fields(
    old: &MdlIacaCertificate<'_>,
    new: &MdlIacaCertificate<'_>,
    link: &X509Certificate,
) -> Result<(), IacaProfileError> {
    if link.profile.version != CertificateVersion::V3 {
        return Err(Field::VersionRejected.into());
    }
    if link.serial.is_empty()
        || link.serial.len() > MAX_X509_SERIAL_BYTES
        || link.serial.iter().all(|byte| *byte == 0)
    {
        return Err(Field::SerialRejected.into());
    }
    if !crypto_constant_time::ct_eq(&link.issuer_der, &old.certificate().subject_der)
        || !crypto_constant_time::ct_eq(&link.subject_der, &new.certificate().issuer_der)
    {
        return Err(Field::NameRejected.into());
    }
    if !crypto_constant_time::ct_eq(&link.spki_der, &new.certificate().spki_der) {
        return Err(Field::KeyRejected.into());
    }
    let at = new.context().configuration().now;
    if link.not_after < link.not_before
        || link.not_after > old.certificate().not_after
        || at < link.not_before
        || at > link.not_after
    {
        return Err(Field::ValidityRejected.into());
    }
    crate::verify_iaca_certificate::verify_authority_fields(link)?;
    crate::verify_iaca_certificate::verify_public_key(link)?;
    if !link
        .profile
        .extensions
        .iter()
        .any(|extension| extension.kind == CertificateExtensionKind::AuthorityKeyIdentifier)
    {
        return Err(Field::ExtensionRejected.into());
    }
    let aki = link
        .authority_key_identifier
        .as_ref()
        .ok_or(Field::KeyIdentifierRejected)?;
    let old_ski = old
        .certificate()
        .subject_key_identifier
        .as_ref()
        .ok_or(Field::KeyIdentifierRejected)?;
    if aki.is_empty() || !crypto_constant_time::ct_eq(aki, old_ski) {
        return Err(Field::KeyIdentifierRejected.into());
    }
    let view = project_certificate(&link.der).map_err(crate::CertificateDetailsError::from)?;
    crate::verify_subject_encoding::verify_signer_subject(&view)?;
    crate::verify_contact_crl::verify_contact(&view, true)?;
    crate::verify_contact_crl::verify_crl(&view)?;
    // Table B.2 makes directoryName conditional on changing the IACA DN.
    // Match original DER, not rendered or normalized name strings.
    if !crypto_constant_time::ct_eq(
        &old.certificate().subject_der,
        &new.certificate().subject_der,
    ) {
        let matched = view.subject_alternative_names().is_some_and(|names|
            names.names().iter().any(|name| matches!(name.value(), GeneralNameValue::DirectoryName(value)
                if crypto_constant_time::ct_eq(value.encoded().der(), &new.certificate().issuer_der))));
        if !matched {
            return Err(Field::NameRejected.into());
        }
    }
    Ok(())
}
