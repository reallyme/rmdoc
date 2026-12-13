// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_signing_certificate::{
    SigningCertificateErrorReason as Shared, SigningCertificateProfile, supported_fields,
};
use crate::{ReaderCredentialError, ReaderCredentialErrorReason as Reason, SsiIssuerTrustContext};
use ssi_trust::TrustConfig;
use ssi_x509::ExtendedKeyUsagePurpose;

const READER_AUTHENTICATION_PURPOSE: &str = "1.0.18013.5.1.6";

pub(crate) fn configuration(cfg: &TrustConfig) -> Result<(), ReaderCredentialError> {
    let [ExtendedKeyUsagePurpose::Other(oid)] = cfg.policy.required_leaf_eku_any_of.as_slice()
    else {
        return Err(Reason::ConfigurationRejected.into());
    };
    if oid.as_str() != READER_AUTHENTICATION_PURPOSE || !cfg.policy.require_positive_leaf_serial {
        return Err(Reason::ConfigurationRejected.into());
    }
    Ok(())
}

pub(crate) fn projected_profile(
    context: &SsiIssuerTrustContext,
) -> Result<(), ReaderCredentialError> {
    let chain = context.decision().chain().ok_or(Reason::ProviderContract)?;
    let leaf = chain.certs.first().ok_or(Reason::ProviderContract)?;
    let parent = chain.certs.get(1).ok_or(Reason::ProviderContract)?;
    supported_fields(leaf, parent, SigningCertificateProfile::Reader).map_err(|reason| {
        let reason = match reason {
            Shared::SubjectRejected => Reason::SubjectRejected,
            Shared::ValidityRejected => Reason::ValidityRejected,
            Shared::SignatureRejected => Reason::SignatureRejected,
            Shared::KeyUsageRejected => Reason::KeyUsageRejected,
            Shared::ExtensionRejected => Reason::ExtensionRejected,
            Shared::KeyIdentifierRejected => Reason::KeyIdentifierRejected,
            Shared::RevocationPointerRejected => Reason::RevocationPointerRejected,
            Shared::ProviderContract => Reason::ProviderContract,
        };
        reason.into()
    })
}
