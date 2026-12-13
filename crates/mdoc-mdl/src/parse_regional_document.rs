// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AAMVA_NAMESPACE, AamvaAttribute, AamvaAttributeValue, EU_MDL_NAMESPACE, ISO_MDL_NAMESPACE,
    IsoAttribute, IsoAttributeValue, MdlDateKind, MdlDocument, MdlError, MdlErrorReason,
    ParsedAamvaAttribute, ParsedEuAttribute, SignedAttributeSource,
};

fn each<'a>(
    mdl: &MdlDocument<'a>,
    name: &str,
    mut check: impl FnMut(SignedAttributeSource, &'a str, &'a [u8]) -> Result<(), MdlError>,
) -> Result<(), MdlError> {
    let document = mdl.document();
    if let Some(namespaces) = document.issuer_signed().namespaces() {
        for namespace in namespaces.namespaces()? {
            let namespace = namespace?;
            if namespace.name().as_str() == name {
                for item in namespace.items()? {
                    let item = item?;
                    check(
                        SignedAttributeSource::Issuer,
                        item.element_identifier().as_str(),
                        item.element_value_cbor(),
                    )?;
                }
            }
        }
    }
    for namespace in document.device_signed().namespaces().namespaces()? {
        let namespace = namespace?;
        if namespace.name().as_str() == name {
            for element in namespace.elements()? {
                let element = element?;
                check(
                    SignedAttributeSource::Device,
                    element.identifier().as_str(),
                    element.value_cbor(),
                )?;
            }
        }
    }
    Ok(())
}
fn issuer_only_iso(mdl: &MdlDocument<'_>) -> Result<(), MdlError> {
    // Both current regional profiles qualify the 2021 Table 5 data model. They
    // do not silently adopt the DIS authorization exception for device fields.
    each(mdl, ISO_MDL_NAMESPACE, |source, name, _| {
        if IsoAttribute::from_identifier(name)?.is_some() && source != SignedAttributeSource::Issuer
        {
            return Err(MdlErrorReason::DisallowedSignedSource.into());
        }
        Ok(())
    })
}
/// AAMVA 1.6 interpretation bound to an actual generic mDL document object.
/// A disclosed field cannot escape its actual regional view:
/// ```compile_fail
/// use mdoc_mdl::{AamvaDocument, DisclosedAamvaAttribute, MdlDocument, MdlError};
/// fn invalid_view<'a>(
///     mdl: &'a MdlDocument<'a>,
/// ) -> Result<Option<DisclosedAamvaAttribute<'a>>, MdlError> {
///     let regional = AamvaDocument::parse(mdl)?;
///     regional.find("DHS_compliance")
/// }
/// ```
pub struct AamvaDocument<'a> {
    mdl: &'a MdlDocument<'a>,
}
impl<'a> AamvaDocument<'a> {
    /// Validate disclosed known AAMVA fields, source rules and disclosed relationships.
    /// Required-on-credential elements are not required disclosures. Deprecated
    /// identifiers remain independent, readable values as required for reader interop.
    /// # Errors
    /// Returns fixed source, field, contradiction or wire/resource failures.
    pub fn parse(mdl: &'a MdlDocument<'a>) -> Result<Self, MdlError> {
        issuer_only_iso(mdl)?;
        let profile = mdl.document().response().encoding_profile();
        each(mdl, AAMVA_NAMESPACE, |source, name, value| {
            if AamvaAttribute::from_identifier(name).is_some() {
                if source != SignedAttributeSource::Issuer {
                    return Err(MdlErrorReason::DisallowedSignedSource.into());
                }
                ParsedAamvaAttribute::parse(name, value, profile)?;
                mdl.find_qualified(AAMVA_NAMESPACE, name)?;
            }
            Ok(())
        })?;
        let view = Self { mdl };
        if let Some(compliance) = view.find("DHS_compliance")?
            && let AamvaAttributeValue::Text(value) = compliance.attribute().value()
            && value.as_str() == "N"
            && (view.find("EDL_credential")?.is_some() || view.find("EDL_credential.v2")?.is_some())
        {
            return Err(MdlErrorReason::ContradictoryAttributes.into());
        }
        // AAMVA adapted 7.2.9 defines exact correspondence only when both fields
        // were disclosed. Missing ISO or AAMVA sex remains unknown, not a zero.
        if let (Some(iso), Some(aamva)) = (mdl.find_iso("sex")?, view.find("sex")?)
            && let (IsoAttributeValue::Unsigned(iso), AamvaAttributeValue::Unsigned(aamva)) =
                (iso.attribute().value(), aamva.attribute().value())
            && iso.value()? != aamva.value()?
        {
            return Err(MdlErrorReason::ContradictoryAttributes.into());
        }
        Ok(view)
    }
    /// Borrow the actual underlying mDL view.
    #[must_use]
    pub const fn mdl(&self) -> &'a MdlDocument<'a> {
        self.mdl
    }
    /// Find one exact AAMVA 1.6 identifier. Missing is never inferred false.
    /// # Errors
    /// Returns fixed unknown-field, source or parsing reasons.
    pub fn find(&'a self, name: &str) -> Result<Option<DisclosedAamvaAttribute<'a>>, MdlError> {
        AamvaAttribute::from_identifier(name).ok_or(MdlErrorReason::UnsupportedAttribute)?;
        let Some(value) = self.mdl.find_qualified(AAMVA_NAMESPACE, name)? else {
            return Ok(None);
        };
        if value.source != SignedAttributeSource::Issuer {
            return Err(MdlErrorReason::DisallowedSignedSource.into());
        }
        Ok(Some(DisclosedAamvaAttribute {
            document: self,
            attribute: ParsedAamvaAttribute::parse(
                value.identifier,
                value.encoded,
                self.mdl.document().response().encoding_profile(),
            )?,
        }))
    }
}
/// AAMVA attribute tied to its actual regional document view.
pub struct DisclosedAamvaAttribute<'a> {
    document: &'a AamvaDocument<'a>,
    attribute: ParsedAamvaAttribute<'a>,
}
impl<'a> DisclosedAamvaAttribute<'a> {
    /// Borrow its actual regional document object.
    #[must_use]
    pub const fn document(&self) -> &'a AamvaDocument<'a> {
        self.document
    }
    /// Borrow the original typed attribute.
    #[must_use]
    pub const fn attribute(&self) -> &ParsedAamvaAttribute<'a> {
        &self.attribute
    }
}
/// Current Regulation (EU) 2026/2266 Annex I interpretation over an actual mDL view.
/// A disclosed field retains its actual regional view:
/// ```compile_fail
/// use mdoc_mdl::{DisclosedEuAttribute, EuMdlDocument, MdlDocument, MdlError};
/// fn invalid_view<'a>(
///     mdl: &'a MdlDocument<'a>,
/// ) -> Result<Option<DisclosedEuAttribute<'a>>, MdlError> {
///     let regional = EuMdlDocument::parse(mdl)?;
///     regional.find("administrative_information")
/// }
/// ```
pub struct EuMdlDocument<'a> {
    mdl: &'a MdlDocument<'a>,
}
impl<'a> EuMdlDocument<'a> {
    /// Validate EU fields, current issuer-only source rules and full-date administration.
    /// EU status/trust/issuer authorization and legal acceptance are separate policy.
    /// # Errors
    /// Returns fixed date/source, field, contradiction or wire/resource failures.
    pub fn parse(mdl: &'a MdlDocument<'a>) -> Result<Self, MdlError> {
        issuer_only_iso(mdl)?;
        let profile = mdl.document().response().encoding_profile();
        each(mdl, EU_MDL_NAMESPACE, |source, name, value| {
            if ["driving_privileges_eu", "administrative_information"].contains(&name) {
                if source != SignedAttributeSource::Issuer {
                    return Err(MdlErrorReason::DisallowedSignedSource.into());
                }
                ParsedEuAttribute::parse(name, value, profile)?;
                mdl.find_qualified(EU_MDL_NAMESPACE, name)?;
            }
            Ok(())
        })?;
        for name in ["issue_date", "expiry_date"] {
            if let Some(attribute) = mdl.find_iso(name)?
                && let IsoAttributeValue::Date(date) = attribute.attribute().value()
                && date.kind() != MdlDateKind::FullDate
            {
                return Err(MdlErrorReason::InvalidDate.into());
            }
        }
        Ok(Self { mdl })
    }
    /// Borrow the actual underlying mDL view.
    #[must_use]
    pub const fn mdl(&self) -> &'a MdlDocument<'a> {
        self.mdl
    }
    /// Find an exact EU extension identifier, without ISO or AAMVA fallback.
    /// # Errors
    /// Returns fixed unknown-field, source, parsing or wire reasons.
    pub fn find(&'a self, name: &str) -> Result<Option<DisclosedEuAttribute<'a>>, MdlError> {
        if !["driving_privileges_eu", "administrative_information"].contains(&name) {
            return Err(MdlErrorReason::UnsupportedAttribute.into());
        }
        let Some(value) = self.mdl.find_qualified(EU_MDL_NAMESPACE, name)? else {
            return Ok(None);
        };
        if value.source != SignedAttributeSource::Issuer {
            return Err(MdlErrorReason::DisallowedSignedSource.into());
        }
        Ok(Some(DisclosedEuAttribute {
            document: self,
            attribute: ParsedEuAttribute::parse(
                value.identifier,
                value.encoded,
                self.mdl.document().response().encoding_profile(),
            )?,
        }))
    }
}
/// EU extension field tied to its actual regional document view.
pub struct DisclosedEuAttribute<'a> {
    document: &'a EuMdlDocument<'a>,
    attribute: ParsedEuAttribute<'a>,
}
impl<'a> DisclosedEuAttribute<'a> {
    /// Borrow its actual regional document object.
    #[must_use]
    pub const fn document(&self) -> &'a EuMdlDocument<'a> {
        self.document
    }
    /// Borrow the original typed EU field.
    #[must_use]
    pub const fn attribute(&self) -> &ParsedEuAttribute<'a> {
        &self.attribute
    }
}
macro_rules! redacted {
    ($name:ident) => {
        impl core::fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(REDACTED)"))
            }
        }
    };
}
redacted!(AamvaDocument);
redacted!(EuMdlDocument);
redacted!(DisclosedAamvaAttribute);
redacted!(DisclosedEuAttribute);
