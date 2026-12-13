// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DocumentType, ElementIdentifier, ErrorReason, Namespace, ReaderError, RequestErrorReason,
};

/// Local per-document namespace work cap, not an ISO limit.
pub const MAX_REQUEST_NAMESPACES: usize = 32;
/// Local per-namespace data-element work cap, not an ISO limit.
pub const MAX_REQUEST_ELEMENTS_PER_NAMESPACE: usize = 64;
/// Local total selected-element work cap across one document, not an ISO limit.
pub const MAX_REQUEST_ELEMENTS: usize = 256;

/// Explicit per-element retention intention; no default enables retention.
///
/// ISO/IEC 18013-5:2021 8.3.2.1.2.1 and the edition-2 DIS 10.2.3 attach
/// a boolean intent to every requested element. A true intent is not proof of
/// legal permission or a command to persist data. Actual retention enforcement,
/// including derived data, belongs to transaction/application policy.
/// Copying this isolated public flag does not copy an identifier or disclosed data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionIntent {
    /// Data is requested only for the current transaction.
    TransactionOnly,
    /// The reader declares that it intends to retain the requested element.
    IntendToRetain,
}

impl RetentionIntent {
    /// Return the boolean to be encoded for this explicitly selected intention.
    #[must_use]
    pub const fn intends_to_retain(self) -> bool {
        matches!(self, Self::IntendToRetain)
    }
}

/// One requested identifier, borrowing its protected owner without a PII copy.
///
/// The view cannot outlive the owning identifier:
/// ```compile_fail
/// use mdoc_core::{ElementIdentifier, ReaderError, RequestedElement, RetentionIntent};
/// fn invalid_lifetime() -> Result<RequestedElement<'static>, ReaderError> {
///     let name = ElementIdentifier::new("age_over_21")?;
///     Ok(RequestedElement::new(
///         &name,
///         RetentionIntent::TransactionOnly,
///     ))
/// }
/// ```
pub struct RequestedElement<'a> {
    identifier: &'a ElementIdentifier,
    retention: RetentionIntent,
}

impl<'a> RequestedElement<'a> {
    /// Borrow an already bounded identifier with an explicit retention intention.
    #[must_use]
    pub const fn new(identifier: &'a ElementIdentifier, retention: RetentionIntent) -> Self {
        Self {
            identifier,
            retention,
        }
    }

    /// Borrow the exact identifier, without normalization or profile inference.
    #[must_use]
    pub const fn identifier(&self) -> &'a ElementIdentifier {
        self.identifier
    }

    /// Return the explicit intention associated with this element alone.
    #[must_use]
    pub const fn retention(&self) -> RetentionIntent {
        self.retention
    }
}

/// A nonempty bounded selection of distinct elements in one borrowed namespace.
pub struct RequestedNamespace<'a> {
    namespace: &'a Namespace,
    elements: &'a [RequestedElement<'a>],
}

impl<'a> RequestedNamespace<'a> {
    /// Validate a namespace selection while preserving caller order and ownership.
    ///
    /// # Errors
    /// Returns fixed empty, local-limit or duplicate-element request reasons.
    pub fn new(
        namespace: &'a Namespace,
        elements: &'a [RequestedElement<'a>],
    ) -> Result<Self, ReaderError> {
        if elements.is_empty() {
            return Err(RequestErrorReason::EmptyElements.into());
        }
        if elements.len() > MAX_REQUEST_ELEMENTS_PER_NAMESPACE {
            return Err(RequestErrorReason::TooManyElements.into());
        }
        // ISO request DataElements is a map, not an overwrite operation. Compare
        // original identifiers exactly. The local count and identifier-byte caps
        // bound pairwise comparison work without allocating a second key set.
        for (index, current) in elements.iter().enumerate() {
            if elements
                .iter()
                .take(index)
                .any(|previous| previous.identifier.as_str() == current.identifier.as_str())
            {
                return Err(RequestErrorReason::DuplicateElement.into());
            }
        }
        Ok(Self {
            namespace,
            elements,
        })
    }

    /// Borrow the exact namespace owner.
    #[must_use]
    pub const fn namespace(&self) -> &'a Namespace {
        self.namespace
    }

    /// Borrow the validated element selection in its original order.
    #[must_use]
    pub const fn elements(&self) -> &'a [RequestedElement<'a>] {
        self.elements
    }
}

/// The common ItemsRequest document/data-selection model, without wire encoding.
///
/// This validates nonempty unique maps from ISO/IEC 18013-5:2021 8.3.2.1.2.1
/// and the edition-2 DIS 10.2.3. It omits optional requestInfo and draft
/// extensions. CBOR framing/encoding belongs to ReallyMe codec; no complete
/// DeviceRequest, reader authentication, trust, disclosure result or acceptance
/// decision is established by constructing this view.
///
/// All identifiers and arrays remain borrowed. The caller owns their protection
/// and destruction. A selection cannot retain a reference to a local array:
/// ```compile_fail
/// use mdoc_core::{DisclosureRequest, DocumentType, ReaderError, RequestedNamespace};
/// fn invalid_lifetime<'a>(
///     doc: &'a DocumentType,
///     namespace: RequestedNamespace<'a>,
/// ) -> Result<DisclosureRequest<'a>, ReaderError> {
///     let namespaces = [namespace];
///     DisclosureRequest::new(doc, &namespaces)
/// }
/// ```
pub struct DisclosureRequest<'a> {
    document_type: &'a DocumentType,
    namespaces: &'a [RequestedNamespace<'a>],
    element_count: usize,
}

impl<'a> DisclosureRequest<'a> {
    /// Validate document selection without allocation, sorting or a retention default.
    ///
    /// # Errors
    /// Returns fixed empty, local-limit, duplicate-namespace or overflow reasons.
    pub fn new(
        document_type: &'a DocumentType,
        namespaces: &'a [RequestedNamespace<'a>],
    ) -> Result<Self, ReaderError> {
        if namespaces.is_empty() {
            return Err(RequestErrorReason::EmptyNamespaces.into());
        }
        if namespaces.len() > MAX_REQUEST_NAMESPACES {
            return Err(RequestErrorReason::TooManyNamespaces.into());
        }
        let mut element_count = 0_usize;
        for current in namespaces {
            element_count = element_count
                .checked_add(current.elements.len())
                .ok_or(ErrorReason::LengthOverflow)?;
            if element_count > MAX_REQUEST_ELEMENTS {
                return Err(RequestErrorReason::TooManyTotalElements.into());
            }
        }
        for (index, current) in namespaces.iter().enumerate() {
            if namespaces
                .iter()
                .take(index)
                .any(|previous| previous.namespace.as_str() == current.namespace.as_str())
            {
                return Err(RequestErrorReason::DuplicateNamespace.into());
            }
        }
        Ok(Self {
            document_type,
            namespaces,
            element_count,
        })
    }

    /// Borrow the exact requested document type without selecting a regional profile.
    #[must_use]
    pub const fn document_type(&self) -> &'a DocumentType {
        self.document_type
    }

    /// Borrow the validated namespaces in caller order.
    #[must_use]
    pub const fn namespaces(&self) -> &'a [RequestedNamespace<'a>] {
        self.namespaces
    }

    /// Return the bounded total number of selected elements across namespaces.
    #[must_use]
    pub const fn element_count(&self) -> usize {
        self.element_count
    }

    /// Find original request metadata for one exactly qualified element.
    ///
    /// ISO/IEC 18013-5:2021 8.3.2.1.2.1 and the DIS 10.2.3 attach
    /// retention intent to an element within its namespace. Missing selection
    /// is distinct from transaction-only retention. Constructor-enforced local
    /// count and identifier-byte caps bound comparisons without allocation.
    /// A returned intention is not permission to persist or proof of disclosure.
    ///
    /// Lookups cannot retain references into local selection arrays:
    /// ```compile_fail
    /// use mdoc_core::{
    ///     DisclosureRequest, DocumentType, ElementIdentifier, Namespace, RequestedElement,
    ///     RequestedNamespace, RetentionIntent,
    /// };
    /// fn invalid_lookup<'a>(
    ///     doc: &'a DocumentType,
    ///     namespace: &'a Namespace,
    ///     id: &'a ElementIdentifier,
    /// ) -> Option<&'a RequestedElement<'a>> {
    ///     let elements = [RequestedElement::new(id, RetentionIntent::TransactionOnly)];
    ///     let groups = [RequestedNamespace::new(namespace, &elements).ok()?];
    ///     let request = DisclosureRequest::new(doc, &groups).ok()?;
    ///     request.requested_element(namespace, id)
    /// }
    /// ```
    #[must_use]
    pub fn requested_element(
        &self,
        namespace: &Namespace,
        identifier: &ElementIdentifier,
    ) -> Option<&'a RequestedElement<'a>> {
        self.namespaces()
            .iter()
            .find(|selected| selected.namespace().as_str() == namespace.as_str())?
            .elements()
            .iter()
            .find(|selected| selected.identifier().as_str() == identifier.as_str())
    }
}

impl core::fmt::Debug for RequestedElement<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RequestedElement(REDACTED)")
    }
}

impl core::fmt::Debug for RequestedNamespace<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RequestedNamespace(REDACTED)")
    }
}

impl core::fmt::Debug for DisclosureRequest<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DisclosureRequest(REDACTED)")
    }
}
