// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{CertificateDetailsError, CertificateDetailsErrorReason as Reason};
use ssi_x509::{
    projections::{CertificateProjections, DistributionPointNameProjection, GeneralNameValue},
    validate_certificate_general_name_uri, validate_general_name_mailbox,
};

// Tables B.3/B.6 require contact mailbox/URI choices when IAN is required. Other
// alternatives are retained by SSI and cannot substitute for a contact choice.
// RFC 5280 sections 4.2.1.6/4.2.1.7 define the shared name syntax. Check every
// supported contact, so one valid entry cannot conceal another malformed name.
// SSI also enforces the certificate URI authority-host profile. Service
// ownership, endpoint approval and reachability remain deployment decisions.
pub(crate) fn verify_contact(
    view: &CertificateProjections<'_>,
    required: bool,
) -> Result<(), CertificateDetailsError> {
    let Some(contact) = view.issuer_alternative_names() else {
        return if required {
            Err(Reason::IssuerContactMissing.into())
        } else {
            Ok(())
        };
    };
    if contact.critical() {
        return Err(Reason::IssuerContactRejected.into());
    }
    let mut found = false;
    for name in contact.names() {
        let validated = match name.value() {
            GeneralNameValue::Rfc822Name(text)
            | GeneralNameValue::UniformResourceIdentifier(text)
                if text.as_str().is_empty() =>
            {
                return Err(Reason::IssuerContactRejected.into());
            }
            GeneralNameValue::Rfc822Name(text) => validate_general_name_mailbox(text.as_str()),
            GeneralNameValue::UniformResourceIdentifier(text) => {
                validate_certificate_general_name_uri(text.as_str())
            }
            _ => continue,
        };
        validated.map_err(|error| Reason::IssuerContactSyntax(error.reason()))?;
        found = true;
    }
    if !found {
        return Err(Reason::IssuerContactRejected.into());
    }
    Ok(())
}

pub(crate) fn verify_crl(view: &CertificateProjections<'_>) -> Result<(), CertificateDetailsError> {
    let extension = view.crl_distribution_points().ok_or(Reason::CrlExtension)?;
    if extension.critical() || extension.points().is_empty() {
        return Err(Reason::CrlExtension.into());
    }
    for point in extension.points() {
        // Tables B.3/B.6 forbid the fields themselves. A present zero-valued
        // reason mask must not be confused with absence or silently discarded.
        if point.reasons().is_some() || point.crl_issuer().is_some() {
            return Err(Reason::CrlForbiddenFields.into());
        }
        let Some(DistributionPointNameProjection::FullName(names)) = point.distribution_point()
        else {
            return Err(Reason::UnsupportedCrlName.into());
        };
        if names.is_empty() {
            return Err(Reason::CrlUri.into());
        }
        for name in names {
            match name.value() {
                GeneralNameValue::UniformResourceIdentifier(text) if !text.as_str().is_empty() => {
                    validate_certificate_general_name_uri(text.as_str())
                        .map_err(|error| Reason::CrlUriSyntax(error.reason()))?;
                }
                GeneralNameValue::UniformResourceIdentifier(_) => return Err(Reason::CrlUri.into()),
                _ => return Err(Reason::UnsupportedCrlName.into()),
            }
        }
    }
    Ok(())
}
