// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, ElementAlternativesErrorReason,
    ElementIdentifier, ErrorReason, Namespace, ReaderError, RequestPlanProfile, RequestedElement,
    RetentionIntent,
};

/// Local references per alternative set, not an ISO limit.
pub const MAX_ALTERNATIVE_SET_ELEMENTS: usize = 16;
/// Local alternative sets per source rule, not an ISO limit.
pub const MAX_ELEMENT_ALTERNATIVE_SETS: usize = 16;
/// Local source rules per document, not an ISO limit.
pub const MAX_DOCUMENT_ALTERNATIVE_RULES: usize = 32;
/// Local aggregate alternative references per document, not an ISO limit.
pub const MAX_DOCUMENT_ALTERNATIVE_REFERENCES: usize = 256;

/// An exact borrowed namespace/element pair from DIS 10.2.4.
///
/// This is metadata, not a decoded value or proof of disclosure. Existing
/// protected identifier owners retain responsibility for destruction.
pub struct ElementReference<'a> {
    namespace: &'a Namespace,
    identifier: &'a ElementIdentifier,
}

impl<'a> ElementReference<'a> {
    /// Borrow already bounded identifiers without normalization or copying names.
    #[must_use]
    pub const fn new(namespace: &'a Namespace, identifier: &'a ElementIdentifier) -> Self {
        Self {
            namespace,
            identifier,
        }
    }

    /// Borrow the exact namespace owner.
    #[must_use]
    pub const fn namespace(&self) -> &'a Namespace {
        self.namespace
    }

    /// Borrow the exact element-identifier owner.
    #[must_use]
    pub const fn identifier(&self) -> &'a ElementIdentifier {
        self.identifier
    }
}

/// One nonempty ordered group whose elements form a single alternative.
///
/// DIS 10.2.4 requires every element of a selected alternative set to be returned.
/// This view models the request only; it does not evaluate returned evidence.
/// Repeated qualified references within one set are rejected by local generation
/// policy, not an ISO uniqueness requirement. Reuse across sets is permitted.
pub struct ElementAlternativeSet<'a> {
    elements: &'a [ElementReference<'a>],
}

impl<'a> ElementAlternativeSet<'a> {
    /// Validate a bounded set without sorting or copying identifiers.
    ///
    /// # Errors
    /// Returns fixed empty, local-limit or local duplicate-reference reasons.
    pub fn new(elements: &'a [ElementReference<'a>]) -> Result<Self, ReaderError> {
        if elements.is_empty() {
            return Err(ElementAlternativesErrorReason::EmptyElementSet.into());
        }
        if elements.len() > MAX_ALTERNATIVE_SET_ELEMENTS {
            return Err(ElementAlternativesErrorReason::TooManyElements.into());
        }
        for (index, current) in elements.iter().enumerate() {
            if elements
                .iter()
                .take(index)
                .any(|previous| same_reference(previous, current))
            {
                return Err(ElementAlternativesErrorReason::DuplicateElement.into());
            }
        }
        Ok(Self { elements })
    }

    /// Borrow members in their original order, without a satisfaction assertion.
    #[must_use]
    pub const fn elements(&self) -> &'a [ElementReference<'a>] {
        self.elements
    }
}

/// Ordered alternatives bound to a source field in one exact direct request.
///
/// DIS 10.2.4 requires requestedElement to occur in NameSpaces and applies its
/// intent_to_retain value to alternatives. A caller cannot override that value.
/// Alternative targets need not themselves occur in the direct selection.
/// Preference order is preserved. This does not recursively expand other rules
/// or combine shared targets into a global retention permission.
///
/// The rule cannot retain a reference to a destroyed alternative-set array:
/// ```compile_fail
/// use mdoc_core::{
///     DisclosureRequest, ElementAlternativeRule, ElementAlternativeSet, ElementReference,
///     ReaderError,
/// };
/// fn invalid_lifetime<'a>(
///     request: &'a DisclosureRequest<'a>,
///     source: &'a ElementReference<'a>,
///     targets: &'a [ElementReference<'a>],
/// ) -> Result<ElementAlternativeRule<'a>, ReaderError> {
///     let sets = [ElementAlternativeSet::new(targets)?];
///     ElementAlternativeRule::new(request, source, &sets)
/// }
/// ```
pub struct ElementAlternativeRule<'a> {
    request: &'a DisclosureRequest<'a>,
    source: &'a ElementReference<'a>,
    selection: &'a RequestedElement<'a>,
    alternatives: &'a [ElementAlternativeSet<'a>],
    reference_count: usize,
}

impl<'a> ElementAlternativeRule<'a> {
    /// Validate shape and bind retention to the original requested source field.
    ///
    /// # Errors
    /// Returns fixed empty/limit, unselected-source or checked-count reasons.
    pub fn new(
        request: &'a DisclosureRequest<'a>,
        source: &'a ElementReference<'a>,
        alternatives: &'a [ElementAlternativeSet<'a>],
    ) -> Result<Self, ReaderError> {
        if alternatives.is_empty() {
            return Err(ElementAlternativesErrorReason::EmptyAlternatives.into());
        }
        if alternatives.len() > MAX_ELEMENT_ALTERNATIVE_SETS {
            return Err(ElementAlternativesErrorReason::TooManyAlternatives.into());
        }
        let selection = request
            .requested_element(source.namespace(), source.identifier())
            .ok_or(ElementAlternativesErrorReason::RequestedElementNotSelected)?;
        let mut reference_count = 0_usize;
        for set in alternatives {
            reference_count = reference_count
                .checked_add(set.elements().len())
                .ok_or(ErrorReason::LengthOverflow)?;
        }
        Ok(Self {
            request,
            source,
            selection,
            alternatives,
            reference_count,
        })
    }

    /// Borrow the exact qualified source-reference view supplied by the caller.
    #[must_use]
    pub const fn requested_element(&self) -> &'a ElementReference<'a> {
        self.source
    }

    /// Borrow the original selected element, rather than a copied retention flag.
    #[must_use]
    pub const fn selection(&self) -> &'a RequestedElement<'a> {
        self.selection
    }

    /// Return this source's intention; it is not aggregate retention permission.
    #[must_use]
    pub const fn retention(&self) -> RetentionIntent {
        self.selection.retention()
    }

    /// Borrow alternative sets in preference order, highest preference first.
    #[must_use]
    pub const fn alternative_sets(&self) -> &'a [ElementAlternativeSet<'a>] {
        self.alternatives
    }

    /// Count references, retaining repeated targets across different sets.
    #[must_use]
    pub const fn reference_count(&self) -> usize {
        self.reference_count
    }
}

/// Draft alternative request information bound to one exact indexed document.
///
/// This is the alternativeDataElements part of DocRequestInfo, not a complete
/// encoder or response verifier. DIS 10.2.2 distinguishes this existing per-document
/// requestInfo slot from DeviceRequestInfo. Alternatives alone do not select
/// request version 1.1; the original plan's version and profile remain explicit.
pub struct DocumentElementAlternatives<'a> {
    plan: &'a DeviceRequestPlan<'a>,
    document_id: DocumentRequestId,
    request: &'a DisclosureRequest<'a>,
    rules: &'a [ElementAlternativeRule<'a>],
    reference_count: usize,
}

impl<'a> DocumentElementAlternatives<'a> {
    /// Bind nonempty bounded rules to the selected draft plan and document index.
    ///
    /// # Errors
    /// Returns fixed profile/index, empty/limit, context or duplicate-source reasons.
    pub fn new(
        plan: &'a DeviceRequestPlan<'a>,
        document_id: DocumentRequestId,
        rules: &'a [ElementAlternativeRule<'a>],
    ) -> Result<Self, ReaderError> {
        if plan.profile() != RequestPlanProfile::Edition2Draft {
            return Err(ElementAlternativesErrorReason::DraftProfileRequired.into());
        }
        let request = plan.document(document_id)?;
        if rules.is_empty() {
            return Err(ElementAlternativesErrorReason::EmptyRules.into());
        }
        if rules.len() > MAX_DOCUMENT_ALTERNATIVE_RULES {
            return Err(ElementAlternativesErrorReason::TooManyRules.into());
        }
        let mut reference_count = 0_usize;
        for (index, rule) in rules.iter().enumerate() {
            if !core::ptr::eq(rule.request, request) {
                return Err(ElementAlternativesErrorReason::WrongRequestContext.into());
            }
            if rules
                .iter()
                .take(index)
                .any(|previous| same_reference(previous.source, rule.source))
            {
                return Err(ElementAlternativesErrorReason::DuplicateRequestedElement.into());
            }
            reference_count = reference_count
                .checked_add(rule.reference_count())
                .ok_or(ErrorReason::LengthOverflow)?;
            if reference_count > MAX_DOCUMENT_ALTERNATIVE_REFERENCES {
                return Err(ElementAlternativesErrorReason::TooManyTotalElements.into());
            }
        }
        Ok(Self {
            plan,
            document_id,
            request,
            rules,
            reference_count,
        })
    }

    /// Borrow the exact original plan; adapters must preserve this association.
    #[must_use]
    pub const fn request_plan(&self) -> &'a DeviceRequestPlan<'a> {
        self.plan
    }

    /// Return the checked public request-array index.
    #[must_use]
    pub const fn document_id(&self) -> DocumentRequestId {
        self.document_id
    }

    /// Borrow the exact selected document request.
    #[must_use]
    pub const fn request(&self) -> &'a DisclosureRequest<'a> {
        self.request
    }

    /// Borrow source rules in original order; shared target intentions stay separate.
    #[must_use]
    pub const fn rules(&self) -> &'a [ElementAlternativeRule<'a>] {
        self.rules
    }

    /// Return bounded total references, including reuse across alternatives.
    #[must_use]
    pub const fn reference_count(&self) -> usize {
        self.reference_count
    }
}

fn same_reference(left: &ElementReference<'_>, right: &ElementReference<'_>) -> bool {
    left.namespace.as_str() == right.namespace.as_str()
        && left.identifier.as_str() == right.identifier.as_str()
}

impl core::fmt::Debug for ElementReference<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ElementReference(REDACTED)")
    }
}
impl core::fmt::Debug for ElementAlternativeSet<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ElementAlternativeSet(REDACTED)")
    }
}
impl core::fmt::Debug for ElementAlternativeRule<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ElementAlternativeRule(REDACTED)")
    }
}
impl core::fmt::Debug for DocumentElementAlternatives<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DocumentElementAlternatives(REDACTED)")
    }
}
