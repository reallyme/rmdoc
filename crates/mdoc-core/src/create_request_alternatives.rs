// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ReaderError, RequestPlanErrorReason};

/// Local work cap for document IDs within one alternative set, not an ISO limit.
pub const MAX_DOCUMENT_SET_REFERENCES: usize = 16;
/// Local work cap for alternative sets within one use case, not an ISO limit.
pub const MAX_USE_CASE_DOCUMENT_SETS: usize = 16;
const STANDARD_PURPOSE_CONTROLLER: &str = "org.iso.jtc1.sc17";

/// An unbound zero-based request-array index, not a credential identifier.
///
/// The edition-2 DIS 10.2.5 defines DocRequestID by array position. Copying
/// this public index copies no identity data. Range validity is established only
/// when a document set is bound to the exact `DeviceRequestPlan` array.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DocumentRequestId(u64);

impl DocumentRequestId {
    /// Preserve the full wire unsigned-integer range before plan-specific checks.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Return the unchanged public index for encoding or checked lookup.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// Whether this use case must be satisfied, independently of its alternatives.
///
/// This public request flag contains no identity data and has no implicit default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UseCaseRequirement {
    /// The draft request requires this use case to be satisfied.
    Mandatory,
    /// The draft request allows this use case to be satisfied.
    Optional,
}

impl UseCaseRequirement {
    /// Return the exact boolean intention to encode for this use case.
    #[must_use]
    pub const fn is_mandatory(self) -> bool {
        matches!(self, Self::Mandatory)
    }
}

/// The three standard purpose hints from the edition-2 DIS 10.2.5.
///
/// These public request hints neither grant permission nor verify a credential.
/// Custom controllers/codes use `PurposeHint`. Copying a standard hint copies no
/// identity data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StandardPurposeHint {
    /// Standard identity-verification purpose.
    IdentityVerification,
    /// Standard driving-privilege-verification purpose.
    DrivingPrivilegeVerification,
    /// Standard age-verification purpose.
    AgeVerification,
}

impl StandardPurposeHint {
    /// Borrow the standard controller identifier without allocating a string.
    #[must_use]
    pub const fn controller(self) -> &'static str {
        STANDARD_PURPOSE_CONTROLLER
    }

    /// Return the specified positive integer code without a numeric cast.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::IdentityVerification => 1,
            Self::DrivingPrivilegeVerification => 2,
            Self::AgeVerification => 3,
        }
    }
}

/// A nonempty bounded set of request IDs, not yet bound to a request array.
///
/// DIS 10.2.5 requires all referenced requests in one set, with alternative sets
/// grouped by a use case. This view does not evaluate responses. Repeated IDs
/// within a set are rejected by local generation policy, not an ISO uniqueness
/// requirement. IDs may be reused across different sets and use cases.
///
/// Even public index arrays cannot be borrowed after their owner is destroyed:
/// ```compile_fail
/// use mdoc_core::{DocumentRequestId, DocumentSet, ReaderError};
/// fn invalid_lifetime() -> Result<DocumentSet<'static>, ReaderError> {
///     let ids = [DocumentRequestId::new(0)];
///     DocumentSet::new(&ids)
/// }
/// ```
pub struct DocumentSet<'a> {
    request_ids: &'a [DocumentRequestId],
}

impl<'a> DocumentSet<'a> {
    /// Validate nonempty bounded membership without sorting or copying indices.
    ///
    /// # Errors
    /// Returns fixed empty, per-set limit or local duplicate-reference reasons.
    pub fn new(request_ids: &'a [DocumentRequestId]) -> Result<Self, ReaderError> {
        if request_ids.is_empty() {
            return Err(RequestPlanErrorReason::EmptyDocumentSet.into());
        }
        if request_ids.len() > MAX_DOCUMENT_SET_REFERENCES {
            return Err(RequestPlanErrorReason::TooManyDocumentReferences.into());
        }
        for (index, current) in request_ids.iter().enumerate() {
            if request_ids
                .iter()
                .take(index)
                .any(|previous| previous == current)
            {
                return Err(RequestPlanErrorReason::DuplicateDocumentReference.into());
            }
        }
        Ok(Self { request_ids })
    }

    /// Borrow the original ordered identifiers; plan binding checks their range.
    #[must_use]
    pub const fn request_ids(&self) -> &'a [DocumentRequestId] {
        self.request_ids
    }
}

/// A draft use case containing alternative document sets and an optional hint.
///
/// This models the DIS 10.2.5 request structure, including qualified
/// purpose hints. RFU fields are reserved. The mandatory flag and alternative
/// membership define the requested coverage. Evaluating the response requires
/// evidence of disclosure, authentication and trust.
pub struct RequestUseCase<'a> {
    requirement: UseCaseRequirement,
    document_sets: &'a [DocumentSet<'a>],
    purpose_hint: Option<StandardPurposeHint>,
    hints: Option<&'a [crate::PurposeHint<'a>]>,
}

impl<'a> RequestUseCase<'a> {
    /// Borrow nonempty bounded alternatives with an explicit mandatory flag.
    ///
    /// # Errors
    /// Returns fixed empty-alternatives or local alternative-count limit reasons.
    pub fn new(
        requirement: UseCaseRequirement,
        document_sets: &'a [DocumentSet<'a>],
        purpose_hint: Option<StandardPurposeHint>,
    ) -> Result<Self, ReaderError> {
        if document_sets.is_empty() {
            return Err(RequestPlanErrorReason::EmptyDocumentSets.into());
        }
        if document_sets.len() > MAX_USE_CASE_DOCUMENT_SETS {
            return Err(RequestPlanErrorReason::TooManyDocumentSets.into());
        }
        Ok(Self {
            requirement,
            document_sets,
            purpose_hint,
            hints: None,
        })
    }

    /// Supply a nonempty unique controller map, including custom full-range codes.
    /// Purpose hints describe the request; they do not grant legal permission.
    /// # Errors
    /// Return fixed empty/count/duplicate or existing document-set reasons.
    pub fn new_with_purpose_hints(
        requirement: UseCaseRequirement,
        document_sets: &'a [DocumentSet<'a>],
        hints: &'a [crate::PurposeHint<'a>],
    ) -> Result<Self, ReaderError> {
        crate::define_purpose_hints::check_hints(hints)?;
        let mut result = Self::new(requirement, document_sets, None)?;
        result.hints = Some(hints);
        Ok(result)
    }

    /// Iterate every qualified hint in order, including the legacy singular hint.
    pub fn purpose_hints(&self) -> impl Iterator<Item = crate::PurposeHintView<'_>> {
        self.purpose_hint
            .map(crate::PurposeHintView::standard)
            .into_iter()
            .chain(
                self.hints
                    .into_iter()
                    .flatten()
                    .map(crate::PurposeHint::view),
            )
    }

    /// Return the explicitly selected public requirement flag.
    #[must_use]
    pub const fn requirement(&self) -> UseCaseRequirement {
        self.requirement
    }

    /// Borrow alternatives in caller order without deduplicating across sets.
    #[must_use]
    pub const fn document_sets(&self) -> &'a [DocumentSet<'a>] {
        self.document_sets
    }

    /// Return the singular standard hint supplied to `new`.
    /// Use `purpose_hints` for the complete map selected by either constructor.
    #[must_use]
    pub const fn purpose_hint(&self) -> Option<StandardPurposeHint> {
        self.purpose_hint
    }
}

impl core::fmt::Debug for DocumentRequestId {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DocumentRequestId(REDACTED)")
    }
}
impl core::fmt::Debug for DocumentSet<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DocumentSet(REDACTED)")
    }
}
impl core::fmt::Debug for RequestUseCase<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RequestUseCase(REDACTED)")
    }
}
