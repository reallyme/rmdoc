// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ISO_MDL_NAMESPACE, IsoAttribute, MDL_DOCUMENT_TYPE, MdlError, MdlErrorReason,
    ParsedIsoAttribute,
};
use mdoc_core::{IsoEncodingProfile, ResponseDocument};

/// Received carrier, separate from successful issuer/device authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignedAttributeSource {
    /// IssuerSignedItems, whose exact bytes require MSO digest and signature checks.
    Issuer,
    /// DeviceSignedItems, requiring device authentication and issuer key authorization.
    Device,
}
/// Validated known ISO fields associated with an actual received mDL document.
/// Missing disclosures never establish absence on the credential or invalidity.
///
/// A view cannot escape the document object:
/// ```compile_fail
/// use mdoc_core::{ErrorReason, ReaderError, UnverifiedDeviceResponse};
/// use mdoc_mdl::{MdlDocument, MdlError};
/// fn invalid_document<'a>(
///     root: &'a UnverifiedDeviceResponse<'a>,
/// ) -> Result<MdlDocument<'a>, MdlError> {
///     let doc = root
///         .document_at(0)?
///         .ok_or(ReaderError::from(ErrorReason::InvalidByteRange))?;
///     MdlDocument::parse(&doc)
/// }
/// ```
pub struct MdlDocument<'a> {
    document: &'a ResponseDocument<'a>,
}
impl<'a> MdlDocument<'a> {
    /// Validate all disclosed known ISO attributes and the selected edition's source rules.
    /// Draft device attributes remain unverified and require issuer authorization;
    /// their presence does not itself establish the secure-area qualification.
    /// # Errors
    /// Returns fixed document-type, field, source, ambiguity or wire failures.
    pub fn parse(document: &'a ResponseDocument<'a>) -> Result<Self, MdlError> {
        if document.document_type().as_str() != MDL_DOCUMENT_TYPE {
            return Err(MdlErrorReason::DocumentType.into());
        }
        let view = Self { document };
        let profile = document.response().encoding_profile();
        if let Some(namespaces) = document.issuer_signed().namespaces() {
            for namespace in namespaces.namespaces()? {
                let namespace = namespace?;
                if namespace.name().as_str() == ISO_MDL_NAMESPACE {
                    for item in namespace.items()? {
                        let item = item?;
                        let name = item.element_identifier().as_str();
                        if IsoAttribute::from_identifier(name)?.is_some() {
                            ParsedIsoAttribute::parse(name, item.element_value_cbor(), profile)?;
                        }
                    }
                }
            }
        }
        for namespace in document.device_signed().namespaces().namespaces()? {
            let namespace = namespace?;
            if namespace.name().as_str() == ISO_MDL_NAMESPACE {
                for element in namespace.elements()? {
                    let element = element?;
                    let name = element.identifier().as_str();
                    if IsoAttribute::from_identifier(name)?.is_some() {
                        // 2021 7.2.1 requires issuer-signed Table 5 elements. The
                        // DIS 13.4.2 deliberately permits authorized device data.
                        if profile == IsoEncodingProfile::Iso2021 {
                            return Err(MdlErrorReason::DisallowedSignedSource.into());
                        }
                        ParsedIsoAttribute::parse(name, element.value_cbor(), profile)?;
                        if view.issuer_value(name)?.is_some() {
                            return Err(MdlErrorReason::DuplicateAttribute.into());
                        }
                    }
                }
            }
        }
        Ok(view)
    }
    /// Borrow the actual response document and its position/context.
    #[must_use]
    pub const fn document(&self) -> &'a ResponseDocument<'a> {
        self.document
    }
    pub(crate) fn issuer_value(&self, name: &str) -> Result<Option<(&'a str, &'a [u8])>, MdlError> {
        if let Some(namespaces) = self.document.issuer_signed().namespaces() {
            for namespace in namespaces.namespaces()? {
                let namespace = namespace?;
                if namespace.name().as_str() == ISO_MDL_NAMESPACE {
                    for item in namespace.items()? {
                        let item = item?;
                        if item.element_identifier().as_str() == name {
                            return Ok(Some((
                                item.element_identifier().as_str(),
                                item.element_value_cbor(),
                            )));
                        }
                    }
                }
            }
        }
        Ok(None)
    }
    /// Find a known exact ISO field without falling back to other namespaces.
    /// Absence is non-disclosure, not false or proof of credential non-compliance.
    /// # Errors
    /// Returns fixed identifier, wire, type or ambiguous-source reasons.
    pub fn find_iso(&'a self, name: &str) -> Result<Option<DisclosedIsoAttribute<'a>>, MdlError> {
        IsoAttribute::from_identifier(name)?.ok_or(MdlErrorReason::UnsupportedAttribute)?;
        let profile = self.document.response().encoding_profile();
        if let Some((name, encoded)) = self.issuer_value(name)? {
            return Ok(Some(DisclosedIsoAttribute {
                document: self,
                source: SignedAttributeSource::Issuer,
                attribute: ParsedIsoAttribute::parse(name, encoded, profile)?,
            }));
        }
        for namespace in self.document.device_signed().namespaces().namespaces()? {
            let namespace = namespace?;
            if namespace.name().as_str() == ISO_MDL_NAMESPACE {
                for element in namespace.elements()? {
                    let element = element?;
                    if element.identifier().as_str() == name {
                        return Ok(Some(DisclosedIsoAttribute {
                            document: self,
                            source: SignedAttributeSource::Device,
                            attribute: ParsedIsoAttribute::parse(
                                element.identifier().as_str(),
                                element.value_cbor(),
                                profile,
                            )?,
                        }));
                    }
                }
            }
        }
        Ok(None)
    }
}
/// Disclosed attribute retaining its actual mDL document and received carrier.
pub struct DisclosedIsoAttribute<'a> {
    document: &'a MdlDocument<'a>,
    source: SignedAttributeSource,
    attribute: ParsedIsoAttribute<'a>,
}
impl<'a> DisclosedIsoAttribute<'a> {
    /// Borrow the actual source document object.
    #[must_use]
    pub const fn document(&self) -> &'a MdlDocument<'a> {
        self.document
    }
    /// Return the received carrier without claiming its authentication succeeded.
    #[must_use]
    pub const fn source(&self) -> SignedAttributeSource {
        self.source
    }
    /// Borrow the parsed original attribute value.
    #[must_use]
    pub const fn attribute(&self) -> &ParsedIsoAttribute<'a> {
        &self.attribute
    }
}
impl core::fmt::Debug for MdlDocument<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlDocument(REDACTED)")
    }
}
impl core::fmt::Debug for DisclosedIsoAttribute<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DisclosedIsoAttribute(REDACTED)")
    }
}

pub(crate) struct QualifiedValue<'a> {
    pub(crate) identifier: &'a str,
    pub(crate) encoded: &'a [u8],
    pub(crate) source: SignedAttributeSource,
}
impl<'a> MdlDocument<'a> {
    pub(crate) fn find_qualified(
        &self,
        namespace_name: &str,
        name: &str,
    ) -> Result<Option<QualifiedValue<'a>>, MdlError> {
        let mut found = None;
        if let Some(namespaces) = self.document.issuer_signed().namespaces() {
            for namespace in namespaces.namespaces()? {
                let namespace = namespace?;
                if namespace.name().as_str() == namespace_name {
                    for item in namespace.items()? {
                        let item = item?;
                        if item.element_identifier().as_str() == name {
                            found = Some(QualifiedValue {
                                identifier: item.element_identifier().as_str(),
                                encoded: item.element_value_cbor(),
                                source: SignedAttributeSource::Issuer,
                            });
                        }
                    }
                }
            }
        }
        for namespace in self.document.device_signed().namespaces().namespaces()? {
            let namespace = namespace?;
            if namespace.name().as_str() == namespace_name {
                for element in namespace.elements()? {
                    let element = element?;
                    if element.identifier().as_str() == name {
                        if found.is_some() {
                            return Err(MdlErrorReason::DuplicateAttribute.into());
                        }
                        found = Some(QualifiedValue {
                            identifier: element.identifier().as_str(),
                            encoded: element.value_cbor(),
                            source: SignedAttributeSource::Device,
                        });
                    }
                }
            }
        }
        Ok(found)
    }
}
