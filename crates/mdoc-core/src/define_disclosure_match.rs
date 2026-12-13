// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DocumentRequestId, EncodedDeviceRequest, RequestedElement, RequestedNamespace, ResponseDocument,
};
use zeroize::ZeroizeOnDrop;

/// Local inventory budget across both signing containers, not an ISO limit.
pub const MAX_DISCLOSURE_MATCH_FIELDS: usize = 512;
/// Local comparison budget for one request/document assessment, not an ISO limit.
pub const MAX_DISCLOSURE_MATCH_COMPARISONS: usize = 262_144;

/// Container location only; neither variant proves a valid signature or MAC.
/// Copying this public location flag copies no identifying data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisclosureOrigin {
    /// The value occurs in an unverified issuer-signed item.
    Issuer,
    /// The value occurs in an unverified device namespace.
    Device,
}

/// Exact-name or explicitly declared alternative coverage, never authentication.
/// The alternative index is the original preference-array position. Copying this
/// disposition copies no identity data or retention permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElementDisclosureDisposition {
    /// The exact requested qualified name was returned in this container.
    Direct(DisclosureOrigin),
    /// All members of this declared alternative set were returned.
    Alternative {
        /// Original zero-based preference position within the source rule.
        set_index: usize,
    },
    /// Neither direct presence nor a complete declared alternative was found.
    Uncovered,
}

pub(crate) struct DisclosedField<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) identifier: &'a str,
    pub(crate) value: &'a [u8],
    pub(crate) origin: DisclosureOrigin,
    pub(crate) used: bool,
}
impl ZeroizeOnDrop for DisclosedField<'_> {}
pub(crate) struct SelectedFieldMatch<'a> {
    pub(crate) namespace: &'a RequestedNamespace<'a>,
    pub(crate) element: &'a RequestedElement<'a>,
    pub(crate) disposition: ElementDisclosureDisposition,
}

impl ZeroizeOnDrop for SelectedFieldMatch<'_> {}

/// Bounded coverage of one explicit indexed request by one actual plain document.
/// This retains the encoded request, including metadata, and the response view.
/// It never establishes a satisfied DocRequest, issuer-filter success, device
/// proof, actual delivery, mDL age substitution or application acceptance.
///
/// ```compile_fail
/// use mdoc_core::{
///     DocumentRequestId, EncodedDeviceRequest, ReaderError, ResponseDocument,
///     UnverifiedDisclosureMatch, match_document_disclosures,
/// };
/// fn invalid<'a>(
///     request: EncodedDeviceRequest<'a>,
///     doc: &'a ResponseDocument<'a>,
/// ) -> Result<UnverifiedDisclosureMatch<'a>, ReaderError> {
///     match_document_disclosures(&request, DocumentRequestId::new(0), doc)
/// }
/// ```
/// The actual response-document view must also remain alive:
/// ```compile_fail
/// use mdoc_core::{
///     DocumentRequestId, EncodedDeviceRequest, ReaderError, ResponseDocument,
///     UnverifiedDisclosureMatch, match_document_disclosures,
/// };
/// fn invalid<'a>(
///     request: &'a EncodedDeviceRequest<'a>,
///     doc: ResponseDocument<'a>,
/// ) -> Result<UnverifiedDisclosureMatch<'a>, ReaderError> {
///     match_document_disclosures(request, DocumentRequestId::new(0), &doc)
/// }
/// ```
pub struct UnverifiedDisclosureMatch<'a> {
    pub(crate) request: &'a EncodedDeviceRequest<'a>,
    pub(crate) document: &'a ResponseDocument<'a>,
    pub(crate) request_id: DocumentRequestId,
    pub(crate) fields: Vec<DisclosedField<'a>>,
    pub(crate) matches: Vec<SelectedFieldMatch<'a>>,
    pub(crate) uncovered: usize,
    pub(crate) unused: usize,
    pub(crate) issuer_filter_required: bool,
}
// Allocations contain borrowed PII pointers and public dispositions only. Original
// value/identifier bytes stay protected by the actual retained input owners.
impl ZeroizeOnDrop for UnverifiedDisclosureMatch<'_> {}
impl<'a> UnverifiedDisclosureMatch<'a> {
    /// Borrow the actual original encoding and its plan/metadata owners.
    #[must_use]
    pub const fn request(&self) -> &'a EncodedDeviceRequest<'a> {
        self.request
    }
    /// Borrow the actual document and original response position/context.
    #[must_use]
    pub const fn document(&self) -> &'a ResponseDocument<'a> {
        self.document
    }
    /// Return the explicitly selected request index; response position is separate.
    #[must_use]
    pub const fn request_id(&self) -> DocumentRequestId {
        self.request_id
    }
    /// Count selected fields without exact-name/declared-alternative coverage.
    #[must_use]
    pub const fn uncovered_element_count(&self) -> usize {
        self.uncovered
    }
    /// Count returned fields unused by direct or selected-alternative coverage.
    /// This is disclosure inventory, not an ISO prohibition on extra values.
    #[must_use]
    pub const fn unused_disclosure_count(&self) -> usize {
        self.unused
    }
    /// Whether this request still requires its issuer AKI filter to be checked.
    /// Coverage alone never performs or bypasses that certificate association.
    #[must_use]
    pub const fn issuer_filter_required(&self) -> bool {
        self.issuer_filter_required
    }
    /// Iterate every selected source in original request order.
    pub fn elements(&self) -> impl Iterator<Item = ElementDisclosureMatch<'_>> {
        self.matches
            .iter()
            .map(|field| ElementDisclosureMatch { owner: self, field })
    }
    /// Iterate every received field, preserving issuer order then device order.
    pub fn disclosures(&self) -> impl Iterator<Item = ReturnedDisclosure<'_>> {
        self.fields
            .iter()
            .map(|field| ReturnedDisclosure { owner: self, field })
    }
    /// Iterate only fields unused by all selected coverage routes.
    pub fn unused_disclosures(&self) -> impl Iterator<Item = ReturnedDisclosure<'_>> {
        self.fields
            .iter()
            .filter(|field| !field.used)
            .map(|field| ReturnedDisclosure { owner: self, field })
    }
}

/// One requested source result retaining the actual immutable match owner.
pub struct ElementDisclosureMatch<'a> {
    owner: &'a UnverifiedDisclosureMatch<'a>,
    field: &'a SelectedFieldMatch<'a>,
}
impl ZeroizeOnDrop for ElementDisclosureMatch<'_> {}
impl<'a> ElementDisclosureMatch<'a> {
    /// Borrow the owner whose request/document association was checked.
    #[must_use]
    pub const fn owner(&self) -> &'a UnverifiedDisclosureMatch<'a> {
        self.owner
    }
    /// Borrow original namespace metadata without replacing its protected owner.
    #[must_use]
    pub const fn namespace(&self) -> &'a RequestedNamespace<'a> {
        self.field.namespace
    }
    /// Borrow the exact source selection and its own retention intention.
    #[must_use]
    pub const fn selected_element(&self) -> &'a RequestedElement<'a> {
        self.field.element
    }
    /// Return the original direct location or preferred complete alternative index.
    #[must_use]
    pub const fn disposition(&self) -> ElementDisclosureDisposition {
        self.field.disposition
    }
}

/// One exact received value retaining its actual coverage/document owner.
pub struct ReturnedDisclosure<'a> {
    owner: &'a UnverifiedDisclosureMatch<'a>,
    field: &'a DisclosedField<'a>,
}
impl ZeroizeOnDrop for ReturnedDisclosure<'_> {}
impl<'a> ReturnedDisclosure<'a> {
    /// Borrow the checked association owner; this contains no authenticity proof.
    #[must_use]
    pub const fn owner(&self) -> &'a UnverifiedDisclosureMatch<'a> {
        self.owner
    }
    /// Borrow exact namespace text from the original response bytes.
    #[must_use]
    pub const fn namespace(&self) -> &str {
        self.field.namespace
    }
    /// Borrow exact element text from the original response bytes.
    #[must_use]
    pub const fn identifier(&self) -> &str {
        self.field.identifier
    }
    /// Borrow the complete original value encoding without normalization.
    #[must_use]
    pub const fn value_cbor(&self) -> &[u8] {
        self.field.value
    }
    /// Return the unverified signing-container location.
    #[must_use]
    pub const fn origin(&self) -> DisclosureOrigin {
        self.field.origin
    }
    /// Whether at least one selected coverage route used this field.
    #[must_use]
    pub const fn used(&self) -> bool {
        self.field.used
    }
}
impl core::fmt::Debug for UnverifiedDisclosureMatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedDisclosureMatch(REDACTED)")
    }
}
impl core::fmt::Debug for ElementDisclosureMatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ElementDisclosureMatch(REDACTED)")
    }
}
impl core::fmt::Debug for ReturnedDisclosure<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReturnedDisclosure(REDACTED)")
    }
}
