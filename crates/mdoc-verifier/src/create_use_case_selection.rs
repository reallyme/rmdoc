// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{RequestCoverageErrorReason as Reason, VerificationError};
use mdoc_core::{DocumentSet, EncodedDeviceRequest, RequestUseCase};
use zeroize::ZeroizeOnDrop;

/// One explicit selected route retaining the actual encoded request and arrays.
/// DIS 10.2.5/.8 select one DocumentSet per selected use case; overlapping possible
/// sets are not an XOR condition on all incidental field coverage.
/// This selector carries no authentication or satisfaction proof.
pub struct UseCaseSelection<'a> {
    request: &'a EncodedDeviceRequest<'a>,
    case: &'a RequestUseCase<'a>,
    set: &'a DocumentSet<'a>,
    case_index: usize,
    set_index: usize,
}
impl ZeroizeOnDrop for UseCaseSelection<'_> {}
impl<'a> UseCaseSelection<'a> {
    /// Select a checked route from the exact original plan, without copying it.
    /// # Errors
    /// Return fixed absent-use-case or original-array index reasons.
    pub fn new(
        request: &'a EncodedDeviceRequest<'a>,
        case_index: usize,
        set_index: usize,
    ) -> Result<Self, VerificationError> {
        let cases = request.plan().use_cases().ok_or(Reason::UseCasesAbsent)?;
        let case = cases.get(case_index).ok_or(Reason::UseCaseIndex)?;
        let set = case
            .document_sets()
            .get(set_index)
            .ok_or(Reason::DocumentSetIndex)?;
        Ok(Self {
            request,
            case,
            set,
            case_index,
            set_index,
        })
    }
    /// Borrow the actual encoded request, including every metadata owner.
    #[must_use]
    pub const fn request(&self) -> &'a EncodedDeviceRequest<'a> {
        self.request
    }
    /// Borrow the original use case and its mandatory/optional flag.
    #[must_use]
    pub const fn use_case(&self) -> &'a RequestUseCase<'a> {
        self.case
    }
    /// Borrow the original selected set, not a reconstructed list of request IDs.
    #[must_use]
    pub const fn document_set(&self) -> &'a DocumentSet<'a> {
        self.set
    }
    /// Return the original zero-based use-case array position.
    #[must_use]
    pub const fn use_case_index(&self) -> usize {
        self.case_index
    }
    /// Return the original zero-based alternative-set position.
    #[must_use]
    pub const fn document_set_index(&self) -> usize {
        self.set_index
    }
}
impl core::fmt::Debug for UseCaseSelection<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UseCaseSelection(REDACTED)")
    }
}
