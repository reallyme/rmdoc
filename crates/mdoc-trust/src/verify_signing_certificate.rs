// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use ssi_x509::{CertificateExtensionKind, SignatureAlgorithm, X509Certificate};
use thiserror::Error;
use zeroize::Zeroizing;

const SECONDS_PER_DAY: i64 = 86_400;
const MAX_READER_CERTIFICATE_DAYS: i64 = 1187;
const MAX_DOCUMENT_SIGNER_CERTIFICATE_DAYS: i64 = 457;

pub(crate) enum SigningCertificateProfile {
    Reader,
    DocumentSigner,
}
impl SigningCertificateProfile {
    const fn maximum_days(self) -> i64 {
        match self {
            Self::Reader => MAX_READER_CERTIFICATE_DAYS,
            Self::DocumentSigner => MAX_DOCUMENT_SIGNER_CERTIFICATE_DAYS,
        }
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub(crate) enum SigningCertificateErrorReason {
    #[error("signing certificate subject rejected")]
    SubjectRejected,
    #[error("signing certificate validity rejected")]
    ValidityRejected,
    #[error("signing certificate signature profile rejected")]
    SignatureRejected,
    #[error("signing certificate usage rejected")]
    KeyUsageRejected,
    #[error("signing certificate extensions rejected")]
    ExtensionRejected,
    #[error("signing certificate key identifiers rejected")]
    KeyIdentifierRejected,
    #[error("signing certificate CRL pointer rejected")]
    RevocationPointerRejected,
    #[error("signing certificate provider contract failed")]
    ProviderContract,
}
use SigningCertificateErrorReason as Reason;

// This is ISO policy shared by two certificate roles, not a second certificate
// parser, chain validator or key-identifier implementation. SSI owns those.
pub(crate) fn supported_fields(
    leaf: &X509Certificate,
    parent: &X509Certificate,
    profile: SigningCertificateProfile,
) -> Result<(), SigningCertificateErrorReason> {
    // Tables B.3/B.6 require these role-specific fields in addition to PKIX.
    // These checks are a subset: original attribute tags, issuer contact values
    // and complete CRL distribution point fields are validated elsewhere.
    if !crate::verify_subject_encoding::has_common_name(&leaf.der, &profile) {
        return Err(Reason::SubjectRejected);
    }
    let duration = leaf
        .not_after
        .unix_timestamp()
        .checked_sub(leaf.not_before.unix_timestamp())
        .ok_or(Reason::ValidityRejected)?;
    let maximum = profile
        .maximum_days()
        .checked_mul(SECONDS_PER_DAY)
        .ok_or(Reason::ProviderContract)?;
    if duration < 0 || duration > maximum {
        return Err(Reason::ValidityRejected);
    }
    if !matches!(
        leaf.profile.signature_algorithm,
        SignatureAlgorithm::EcdsaSha256
            | SignatureAlgorithm::EcdsaSha384
            | SignatureAlgorithm::EcdsaSha512
    ) {
        return Err(Reason::SignatureRejected);
    }
    let usage = leaf.key_usage.as_ref().ok_or(Reason::KeyUsageRejected)?;
    if !usage.digital_signature
        || usage.content_commitment
        || usage.key_encipherment
        || usage.data_encipherment
        || usage.key_agreement
        || usage.key_cert_sign
        || usage.crl_sign
        || usage.encipher_only
        || usage.decipher_only
    {
        return Err(Reason::KeyUsageRejected);
    }
    let extensions = &leaf.profile.extensions;
    for kind in [
        CertificateExtensionKind::KeyUsage,
        CertificateExtensionKind::ExtendedKeyUsage,
        CertificateExtensionKind::SubjectKeyIdentifier,
        CertificateExtensionKind::AuthorityKeyIdentifier,
        CertificateExtensionKind::CrlDistributionPoints,
    ] {
        if !extensions.iter().any(|extension| extension.kind == kind) {
            return Err(Reason::ExtensionRejected);
        }
    }
    // Tables B.3/B.6 mark KU/EKU critical and permit additional extensions only
    // as non-critical. A known additional extension is not exempt from that rule.
    for extension in extensions {
        let critical = matches!(
            extension.kind,
            CertificateExtensionKind::KeyUsage | CertificateExtensionKind::ExtendedKeyUsage
        );
        if extension.critical != critical {
            return Err(Reason::ExtensionRejected);
        }
    }
    let ski = leaf
        .subject_key_identifier
        .as_ref()
        .ok_or(Reason::KeyIdentifierRejected)?;
    let computed = Zeroizing::new(
        leaf.rfc5280_method_one_key_identifier()
            .ok_or(Reason::KeyIdentifierRejected)?,
    );
    if !crypto_constant_time::ct_eq(ski, computed.as_slice()) {
        return Err(Reason::KeyIdentifierRejected);
    }
    let aki = leaf
        .authority_key_identifier
        .as_ref()
        .ok_or(Reason::KeyIdentifierRejected)?;
    let parent_ski = parent
        .subject_key_identifier
        .as_ref()
        .ok_or(Reason::KeyIdentifierRejected)?;
    if aki.is_empty() || !crypto_constant_time::ct_eq(aki, parent_ski) {
        return Err(Reason::KeyIdentifierRejected);
    }
    if leaf.profile.crl_distribution_point_uris.is_empty()
        || leaf
            .profile
            .crl_distribution_point_uris
            .iter()
            .any(String::is_empty)
    {
        return Err(Reason::RevocationPointerRejected);
    }
    Ok(())
}
