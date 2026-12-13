// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    IacaProfileError, IacaProfileErrorReason as Reason, IssuerCertificateScope,
    SsiIssuerTrustContext,
};
use mdoc_core::IsoEncodingProfile;
use ssi_x509::{
    CertificateExtensionKind, CertificateVersion, MAX_X509_SERIAL_BYTES, PublicKeyProfile,
    SignatureAlgorithm, X509Certificate, parse_subject_public_key_info_der,
    projections::{CertificateProjections, project_certificate},
};
use time::UtcOffset;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const MAX_IACA_VALIDITY_YEARS: i32 = 20;
const SEC1_UNCOMPRESSED: u8 = 4;
// Table B.1 names these curves and requires a complete uncompressed EC point.
const ISO_EC_POINT_LENGTHS: &[(&str, usize)] = &[
    ("1.2.840.10045.3.1.7", 65),
    ("1.3.132.0.34", 97),
    ("1.3.132.0.35", 133),
    ("1.3.36.3.3.2.8.1.1.7", 65),
    ("1.3.36.3.3.2.8.1.1.9", 81),
    ("1.3.36.3.3.2.8.1.1.11", 97),
    ("1.3.36.3.3.2.8.1.1.13", 129),
];

/// Original IACA field evidence borrowed from the actual selected issuer path.
/// SSI has already validated that path. IssuerAuth, serial entropy provenance,
/// issuer programme authorization and link-certificate policy remain separate.
pub struct MdlIacaCertificate<'a> {
    context: &'a SsiIssuerTrustContext,
    certificate: &'a X509Certificate,
    profile: IsoEncodingProfile,
    view: CertificateProjections<'a>,
}

impl ZeroizeOnDrop for MdlIacaCertificate<'_> {}

impl MdlIacaCertificate<'_> {
    /// Borrow the path, status and configuration which selected this IACA.
    #[must_use]
    pub const fn context(&self) -> &SsiIssuerTrustContext {
        self.context
    }

    /// Borrow the selected root certificate under the protected context owner.
    #[must_use]
    pub const fn certificate(&self) -> &X509Certificate {
        self.certificate
    }

    /// Return the explicitly selected ISO edition profile.
    #[must_use]
    pub const fn profile(&self) -> IsoEncodingProfile {
        self.profile
    }

    /// Borrow the original subject, contact and distribution-point projections.
    #[must_use]
    pub const fn projections(&self) -> &CertificateProjections<'_> {
        &self.view
    }
}

impl core::fmt::Debug for MdlIacaCertificate<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("MdlIacaCertificate(REDACTED)")
    }
}

/// Check supported IACA root fields from Table B.1 of the selected ISO edition.
/// The 2021 profile requires a CRL pointer. The edition-2 draft permits
/// its absence, while retaining the restrictions on every present pointer.
/// An opt-in profile receipt preserves the existing deployment trust decision.
/// It cannot infer the root serial's random-generation process from DER.
///
/// ```compile_fail
/// use mdoc_core::IsoEncodingProfile;
/// use mdoc_trust::{
///     IacaProfileError, MdlIacaCertificate, SsiIssuerTrustContext, verify_mdl_iaca_certificate,
/// };
/// fn invalid<'a>(
///     context: SsiIssuerTrustContext,
/// ) -> Result<MdlIacaCertificate<'a>, IacaProfileError> {
///     verify_mdl_iaca_certificate(&context, IsoEncodingProfile::Iso2021)
/// }
/// ```
/// # Errors
/// Returns fixed scope, context, field, validity, key or extension reasons.
pub fn verify_mdl_iaca_certificate(
    context: &SsiIssuerTrustContext,
    profile: IsoEncodingProfile,
) -> Result<MdlIacaCertificate<'_>, IacaProfileError> {
    if context.scope() != IssuerCertificateScope::MobileDrivingLicence {
        return Err(Reason::ScopeRejected.into());
    }
    let chain = context.decision().chain().ok_or(Reason::ContextRejected)?;
    let certificate = chain.certs.last().ok_or(Reason::ContextRejected)?;
    if certificate.profile.version != CertificateVersion::V3 {
        return Err(Reason::VersionRejected.into());
    }
    if certificate.serial.is_empty()
        || certificate.serial.len() > MAX_X509_SERIAL_BYTES
        || certificate.serial.iter().all(|byte| *byte == 0)
    {
        return Err(Reason::SerialRejected.into());
    }
    if !crypto_constant_time::ct_eq(&certificate.issuer_der, &certificate.subject_der) {
        return Err(Reason::NameRejected.into());
    }
    verify_validity(certificate)?;
    verify_authority_fields(certificate)?;
    verify_public_key(certificate)?;
    let view =
        project_certificate(&certificate.der).map_err(crate::CertificateDetailsError::from)?;
    // Tables B.1 and B.3 share the original mDL subject/commonName encodings.
    crate::verify_subject_encoding::verify_signer_subject(&view)?;
    if !crate::verify_subject_encoding::has_common_name(
        &certificate.der,
        &crate::verify_signing_certificate::SigningCertificateProfile::DocumentSigner,
    ) {
        return Err(Reason::NameRejected.into());
    }
    crate::verify_contact_crl::verify_contact(&view, true)?;
    let check_crl = match profile {
        IsoEncodingProfile::Iso2021 => true,
        IsoEncodingProfile::Edition2Draft => view.crl_distribution_points().is_some(),
    };
    if check_crl {
        crate::verify_contact_crl::verify_crl(&view)?;
    }
    Ok(MdlIacaCertificate {
        context,
        certificate,
        profile,
        view,
    })
}

fn verify_validity(certificate: &X509Certificate) -> Result<(), IacaProfileError> {
    let start = certificate.not_before.to_offset(UtcOffset::UTC);
    let end = certificate.not_after.to_offset(UtcOffset::UTC);
    let maximum_year = start
        .year()
        .checked_add(MAX_IACA_VALIDITY_YEARS)
        .ok_or(Reason::ValidityRejected)?;
    // Table B.1 expresses its ceiling in years. Comparing calendar components
    // preserves leap days instead of assuming that every year has 365 days.
    let maximum = (
        maximum_year,
        u8::from(start.month()),
        start.day(),
        start.time(),
    );
    let actual = (end.year(), u8::from(end.month()), end.day(), end.time());
    if end < start || actual > maximum {
        return Err(Reason::ValidityRejected.into());
    }
    Ok(())
}

pub(crate) fn verify_authority_fields(
    certificate: &X509Certificate,
) -> Result<(), IacaProfileError> {
    if !matches!(
        certificate.profile.signature_algorithm,
        SignatureAlgorithm::EcdsaSha256
            | SignatureAlgorithm::EcdsaSha384
            | SignatureAlgorithm::EcdsaSha512
    ) {
        return Err(Reason::SignatureRejected.into());
    }
    let constraints = certificate
        .basic_constraints
        .as_ref()
        .ok_or(Reason::ConstraintsRejected)?;
    if !constraints.ca || constraints.path_len_constraint != Some(0) {
        return Err(Reason::ConstraintsRejected.into());
    }
    let usage = certificate
        .key_usage
        .as_ref()
        .ok_or(Reason::KeyUsageRejected)?;
    if !usage.key_cert_sign
        || !usage.crl_sign
        || usage.digital_signature
        || usage.content_commitment
        || usage.key_encipherment
        || usage.data_encipherment
        || usage.key_agreement
        || usage.encipher_only
        || usage.decipher_only
    {
        return Err(Reason::KeyUsageRejected.into());
    }
    for kind in [
        CertificateExtensionKind::BasicConstraints,
        CertificateExtensionKind::KeyUsage,
        CertificateExtensionKind::SubjectKeyIdentifier,
    ] {
        if !certificate
            .profile
            .extensions
            .iter()
            .any(|extension| extension.kind == kind)
        {
            return Err(Reason::ExtensionRejected.into());
        }
    }
    // Table B.1 marks only BasicConstraints and KeyUsage critical. Additional
    // extensions retain the table's noncritical extension rule.
    for extension in &certificate.profile.extensions {
        let critical = matches!(
            extension.kind,
            CertificateExtensionKind::BasicConstraints | CertificateExtensionKind::KeyUsage
        );
        if extension.critical != critical {
            return Err(Reason::ExtensionRejected.into());
        }
    }
    let identifier = certificate
        .subject_key_identifier
        .as_ref()
        .ok_or(Reason::KeyIdentifierRejected)?;
    let computed = Zeroizing::new(
        certificate
            .rfc5280_method_one_key_identifier()
            .ok_or(Reason::KeyIdentifierRejected)?,
    );
    if !crypto_constant_time::ct_eq(identifier, computed.as_slice()) {
        return Err(Reason::KeyIdentifierRejected.into());
    }
    Ok(())
}

pub(crate) fn verify_public_key(certificate: &X509Certificate) -> Result<(), IacaProfileError> {
    let PublicKeyProfile::Ec {
        curve: Some(curve), ..
    } = &certificate.profile.public_key
    else {
        return Err(Reason::KeyRejected.into());
    };
    let expected = ISO_EC_POINT_LENGTHS
        .iter()
        .find_map(|(oid, bytes)| (*oid == curve.as_str()).then_some(*bytes))
        .ok_or(Reason::KeyRejected)?;
    // The selected SSI certificate already retains its exact SPKI. Inspect that
    // component without imposing a smaller whole-certificate decoder limit.
    let public = parse_subject_public_key_info_der(&certificate.spki_der)
        .map_err(|_| Reason::KeyRejected)?;
    let point = public.public_key;
    if point.first() != Some(&SEC1_UNCOMPRESSED) || point.len() != expected {
        return Err(Reason::KeyRejected.into());
    }
    Ok(())
}
