// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DisclosureRequest, DocumentRequestId, ElementIdentifier, ErrorReason, Namespace,
    ProtocolVersion, ReaderError, RequestPlanErrorReason, RequestUseCase, RequestedElement,
};

/// Local document-array work cap per request plan, not an ISO limit.
pub const MAX_REQUEST_PLAN_DOCUMENTS: usize = 16;
/// Local selected-element work cap across a request plan, not an ISO limit.
pub const MAX_REQUEST_PLAN_ELEMENTS: usize = 1024;
/// Local use-case work cap per request plan, not an ISO limit.
pub const MAX_REQUEST_PLAN_USE_CASES: usize = 16;
/// Local document-reference work cap across all alternatives, not an ISO limit.
pub const MAX_REQUEST_PLAN_REFERENCES: usize = 256;
const COMMON_REQUEST_VERSION: &str = "1.0";
const DRAFT_INFO_REQUEST_VERSION: &str = "1.1";

/// Explicit reader request target; draft features never silently enable themselves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestPlanProfile {
    /// ISO/IEC 18013-5:2021 request structure.
    Iso2021,
    /// The edition-2 DIS request structure.
    Edition2Draft,
}
impl RequestPlanProfile {
    /// Return the ISO CBOR encoding profile selected for this request.
    pub const fn encoding_profile(self) -> crate::IsoEncodingProfile {
        match self {
            Self::Iso2021 => crate::IsoEncodingProfile::Iso2021,
            Self::Edition2Draft => crate::IsoEncodingProfile::Edition2Draft,
        }
    }
}

/// An immutable bounded document-selection plan with optional draft use cases.
///
/// This is a reader model, not encoded DeviceRequest or authentication evidence.
/// CBOR belongs in ReallyMe codec and cryptography in its published providers.
/// Metadata-aware encoding and authentication payloads retain this plan.
/// Signature production, delivery and response satisfaction remain separate.
///
/// The plan cannot outlive the actual ordered request array to which IDs bind:
/// ```compile_fail
/// use mdoc_core::{DeviceRequestPlan, DisclosureRequest, ReaderError, RequestPlanProfile};
/// fn invalid_lifetime<'a>(
///     selection: DisclosureRequest<'a>,
/// ) -> Result<DeviceRequestPlan<'a>, ReaderError> {
///     let documents = [selection];
///     DeviceRequestPlan::new(RequestPlanProfile::Iso2021, &documents, None)
/// }
/// ```
pub struct DeviceRequestPlan<'a> {
    profile: RequestPlanProfile,
    documents: &'a [DisclosureRequest<'a>],
    use_cases: Option<&'a [RequestUseCase<'a>]>,
    element_count: usize,
    reference_count: usize,
}

impl<'a> DeviceRequestPlan<'a> {
    /// Validate counts, profile and every draft index against this exact array.
    ///
    /// # Errors
    /// Returns fixed plan structure, profile, local-limit, reference or overflow reasons.
    pub fn new(
        profile: RequestPlanProfile,
        documents: &'a [DisclosureRequest<'a>],
        use_cases: Option<&'a [RequestUseCase<'a>]>,
    ) -> Result<Self, ReaderError> {
        if documents.is_empty() {
            return Err(RequestPlanErrorReason::EmptyDocuments.into());
        }
        if documents.len() > MAX_REQUEST_PLAN_DOCUMENTS {
            return Err(RequestPlanErrorReason::TooManyDocuments.into());
        }
        // 2021 8.3.2.1.2.1 and DIS 10.2.3 use an ordered array. Equal document
        // types can represent different selections; merging them would change
        // the zero-based DocRequestID relationship defined by DIS 10.2.5.
        let mut element_count = 0_usize;
        for document in documents {
            element_count = element_count
                .checked_add(document.element_count())
                .ok_or(ErrorReason::LengthOverflow)?;
            if element_count > MAX_REQUEST_PLAN_ELEMENTS {
                return Err(RequestPlanErrorReason::TooManyTotalElements.into());
            }
        }
        let mut reference_count = 0_usize;
        if let Some(cases) = use_cases {
            if profile == RequestPlanProfile::Iso2021 {
                return Err(RequestPlanErrorReason::DraftFeatureNotAllowed.into());
            }
            if cases.is_empty() {
                return Err(RequestPlanErrorReason::EmptyUseCases.into());
            }
            if cases.len() > MAX_REQUEST_PLAN_USE_CASES {
                return Err(RequestPlanErrorReason::TooManyUseCases.into());
            }
            for case in cases {
                for set in case.document_sets() {
                    reference_count = reference_count
                        .checked_add(set.request_ids().len())
                        .ok_or(ErrorReason::LengthOverflow)?;
                    if reference_count > MAX_REQUEST_PLAN_REFERENCES {
                        return Err(RequestPlanErrorReason::TooManyTotalReferences.into());
                    }
                    for id in set.request_ids() {
                        lookup(documents, *id)?;
                    }
                }
            }
        }
        Ok(Self {
            profile,
            documents,
            use_cases,
            element_count,
            reference_count,
        })
    }

    /// Return the explicitly selected standards profile.
    #[must_use]
    pub const fn profile(&self) -> RequestPlanProfile {
        self.profile
    }

    /// Borrow the exact original document array without deduplication or sorting.
    #[must_use]
    pub const fn documents(&self) -> &'a [DisclosureRequest<'a>] {
        self.documents
    }

    /// Borrow optional draft use-case information; absence differs from an empty list.
    #[must_use]
    pub const fn use_cases(&self) -> Option<&'a [RequestUseCase<'a>]> {
        self.use_cases
    }

    /// Return the bounded aggregate selected-element count.
    #[must_use]
    pub const fn element_count(&self) -> usize {
        self.element_count
    }

    /// Return the bounded total reference count, including repeats across alternatives.
    #[must_use]
    pub const fn reference_count(&self) -> usize {
        self.reference_count
    }

    /// Return the request version implied by this supported model subset.
    ///
    /// DIS 10.2.2 requires 1.1 when deviceRequestInfo or readerAuthAll is present.
    /// This model supports only the use-case form of deviceRequestInfo, with no
    /// readerAuthAll. Adding that authentication feature must retain its version gate.
    #[must_use]
    pub const fn wire_version(&self) -> &'static str {
        if self.use_cases.is_some() {
            DRAFT_INFO_REQUEST_VERSION
        } else {
            COMMON_REQUEST_VERSION
        }
    }

    /// Apply the engagement major ceiling, separately from feature negotiation.
    ///
    /// 2021 8.3.2.1.2.1 and DIS 10.2.2 compare major numbers, not minor numbers.
    /// This neither accepts an unsupported engagement nor supplies missing context.
    ///
    /// # Errors
    /// Returns the existing fixed version/major-ceiling reasons.
    pub fn ensure_engagement_major_ceiling(
        &self,
        engagement: ProtocolVersion<'_>,
    ) -> Result<(), ReaderError> {
        ProtocolVersion::parse(self.wire_version())?.ensure_major_not_newer_than(engagement)
    }

    /// Look up a public wire index without truncation or unchecked indexing.
    ///
    /// # Errors
    /// Returns `DocumentReferenceOutOfRange` for every invalid/unrepresentable index.
    pub fn document(
        &self,
        id: DocumentRequestId,
    ) -> Result<&'a DisclosureRequest<'a>, ReaderError> {
        lookup(self.documents, id)
    }

    /// Find original selection metadata within the exact indexed request.
    ///
    /// Equal document types are not interchangeable: DIS 10.2.5 binds request
    /// references to array position. An unrequested field returns `Ok(None)`;
    /// a transaction-only selected field remains `Ok(Some(...))`. Neither result
    /// establishes disclosure, authenticity, trust or retention permission.
    ///
    /// # Errors
    /// Returns `DocumentReferenceOutOfRange` for an invalid or unrepresentable index.
    pub fn requested_element(
        &self,
        id: DocumentRequestId,
        namespace: &Namespace,
        identifier: &ElementIdentifier,
    ) -> Result<Option<&'a RequestedElement<'a>>, ReaderError> {
        Ok(self.document(id)?.requested_element(namespace, identifier))
    }
}

fn lookup<'a>(
    documents: &'a [DisclosureRequest<'a>],
    id: DocumentRequestId,
) -> Result<&'a DisclosureRequest<'a>, ReaderError> {
    let index = usize::try_from(id.value())
        .map_err(|_| RequestPlanErrorReason::DocumentReferenceOutOfRange)?;
    documents
        .get(index)
        .ok_or(RequestPlanErrorReason::DocumentReferenceOutOfRange.into())
}

impl core::fmt::Debug for DeviceRequestPlan<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DeviceRequestPlan(REDACTED)")
    }
}
