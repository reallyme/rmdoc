// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_document::QualifiedValue;
use crate::{
    ISO_MDL_NAMESPACE, IsoAttribute, IsoAttributeValue, MdlDocument, MdlIssuerSubject,
    ParsedIsoAttribute, ProfileError, ProfileErrorReason as Reason, SignedAttributeSource,
};
use zeroize::{DefaultIsZeroes, Zeroize, ZeroizeOnDrop};

const COUNTRY_CODE_BYTES: usize = 2;

/// Subject relationship actually assessed for one issuer-signed disclosed claim.
/// These classifications contain no claim values or identifiers and may be copied.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum IssuerSubjectClaimStatus {
    /// No issuer claim was disclosed; this does not prove absence on the credential.
    #[default]
    NotDisclosed,
    /// The disclosed value matches the certificate or explicit effective subject.
    Matched,
    /// Jurisdiction has the certificate country prefix, but there is no exact
    /// certificate/effective jurisdiction constraint to compare. This is not
    /// registry qualification or authority to issue in that subdivision.
    CountryPrefixOnly,
}
// Erasure must remove a positive assessment, never reset metadata to success.
impl DefaultIsZeroes for IssuerSubjectClaimStatus {}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct SubjectClaimBindings {
    pub(crate) country: IssuerSubjectClaimStatus,
    pub(crate) jurisdiction: IssuerSubjectClaimStatus,
}

pub(crate) fn ensure_issuer_only_iso_sources(mdl: &MdlDocument<'_>) -> Result<(), ProfileError> {
    // A typed or issuer-authorized device value remains unauthenticated until
    // device proof succeeds. Preserve the existing issuer-only profile boundary.
    for namespace in mdl
        .document()
        .device_signed()
        .namespaces()
        .namespaces()
        .map_err(crate::MdlError::from)?
    {
        let namespace = namespace.map_err(crate::MdlError::from)?;
        if namespace.name().as_str() == ISO_MDL_NAMESPACE {
            for element in namespace.elements().map_err(crate::MdlError::from)? {
                let element = element.map_err(crate::MdlError::from)?;
                if IsoAttribute::from_identifier(element.identifier().as_str())?.is_some() {
                    return Err(Reason::DeviceAuthenticationRequired.into());
                }
            }
        }
    }
    Ok(())
}

// This selector does not authenticate a document. Its callers must first bind
// their opaque issuer proof to this exact mDL view; device grants are not proof.
pub(crate) fn issuer_value<'a>(
    mdl: &MdlDocument<'a>,
    namespace: &str,
    name: &str,
) -> Result<Option<QualifiedValue<'a>>, ProfileError> {
    let field = mdl.find_qualified(namespace, name)?;
    if field
        .as_ref()
        .is_some_and(|value| value.source != SignedAttributeSource::Issuer)
    {
        return Err(Reason::DeviceAuthenticationRequired.into());
    }
    Ok(field)
}

pub(crate) fn match_disclosed_subject(
    mdl: &MdlDocument<'_>,
    subject: &MdlIssuerSubject,
) -> Result<SubjectClaimBindings, ProfileError> {
    let country = subject.country()?;
    let encoding = mdl.document().response().encoding_profile();
    let mut bindings = SubjectClaimBindings {
        country: IssuerSubjectClaimStatus::NotDisclosed,
        jurisdiction: IssuerSubjectClaimStatus::NotDisclosed,
    };
    // 2021 7.2.1/B.1.4 and DIS 13.4.2/B.1.4 bind disclosed values
    // to the selected DS subject. Missing disclosure never repairs a mismatch.
    if let Some(field) = issuer_value(mdl, ISO_MDL_NAMESPACE, "issuing_country")? {
        let value = ParsedIsoAttribute::parse(field.identifier, field.encoded, encoding)?;
        if !matches!(value.value(), IsoAttributeValue::Country(value) if value.as_str() == country)
        {
            return Err(Reason::IssuerCountryMismatch.into());
        }
        bindings.country = IssuerSubjectClaimStatus::Matched;
    }
    if let Some(field) = issuer_value(mdl, ISO_MDL_NAMESPACE, "issuing_jurisdiction")? {
        let value = ParsedIsoAttribute::parse(field.identifier, field.encoded, encoding)?;
        let IsoAttributeValue::Text(value) = value.value() else {
            return Err(Reason::ProviderContract.into());
        };
        let text = value.as_str();
        let certificate = subject.certificate_jurisdiction()?;
        let effective = subject.effective_jurisdiction()?;
        if text.get(..COUNTRY_CODE_BYTES) != Some(country)
            || certificate.is_some_and(|scope| scope != text)
            || effective.is_some_and(|scope| scope != text)
        {
            return Err(Reason::IssuerJurisdictionMismatch.into());
        }
        bindings.jurisdiction = if certificate.is_some() || effective.is_some() {
            IssuerSubjectClaimStatus::Matched
        } else {
            IssuerSubjectClaimStatus::CountryPrefixOnly
        };
    }
    Ok(bindings)
}
