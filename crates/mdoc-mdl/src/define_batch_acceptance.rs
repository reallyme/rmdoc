// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::MdlProfileReceipt;
use mdoc_verifier::AuthenticatedRequestDocuments;
use rmdoc_proto::v1::{BatchAcceptanceDisposition, BatchAcceptanceOutcome, BatchAcceptancePolicy};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Scoped assessment of all selected mDL requests under explicit local policy.
/// The outcome is schema-owned. Only an immutable, internally accepted assessment
/// can yield an `AcceptedMdlBatch`; a generated summary is not a proof capability.
/// Actual delivery, consent, holder liveness and legal acceptance remain external.
/// Acceptance applies at the retained snapshot and is not an ongoing permission.
///
/// The assessment cannot outlive the atomic authentication owner:
/// ```compile_fail
/// use mdoc_mdl::{MdlBatchAssessment, MdlProfileReceipt, ProfileError, assess_mdl_batch};
/// use mdoc_verifier::AuthenticatedRequestDocuments;
/// use rmdoc_proto::v1::BatchAcceptancePolicy;
/// fn invalid<'a>(
///     proof: AuthenticatedRequestDocuments<'a>,
///     profiles: &'a [&'a MdlProfileReceipt<'a>],
///     policy: &'a BatchAcceptancePolicy,
/// ) -> Result<MdlBatchAssessment<'a>, ProfileError> {
///     assess_mdl_batch(&proof, profiles, policy)
/// }
/// ```
pub struct MdlBatchAssessment<'a> {
    pub(crate) authentication: &'a AuthenticatedRequestDocuments<'a>,
    pub(crate) profiles: &'a [&'a MdlProfileReceipt<'a>],
    pub(crate) policy: &'a BatchAcceptancePolicy,
    pub(crate) outcome: BatchAcceptanceOutcome,
    pub(crate) selected: Zeroizing<Vec<[bool; mdoc_core::MAX_DISCLOSURE_MATCH_FIELDS]>>,
}
impl ZeroizeOnDrop for MdlBatchAssessment<'_> {}
impl<'a> MdlBatchAssessment<'a> {
    /// Borrow the actual atomic issuer/content/device proof and original mapping.
    #[must_use]
    pub const fn authentication(&self) -> &'a AuthenticatedRequestDocuments<'a> {
        self.authentication
    }
    /// Borrow profile receipts in original association order, including explicit reuse.
    #[must_use]
    pub const fn profiles(&self) -> &'a [&'a MdlProfileReceipt<'a>] {
        self.profiles
    }
    /// Borrow the actual immutable schema-owned policy evaluated for this batch.
    #[must_use]
    pub const fn policy(&self) -> &'a BatchAcceptancePolicy {
        self.policy
    }
    /// Borrow the guarded application summary. No credential bytes are copied.
    #[must_use]
    pub const fn outcome(&self) -> &BatchAcceptanceOutcome {
        &self.outcome
    }
    /// Borrow only authenticated values used by the selected whole coverage routes,
    /// including exact age witnesses. Failed and unused alternatives contribute no
    /// values. This does not grant retention permission or imply whole-batch acceptance.
    /// # Errors
    /// Return a fixed original association index or internal evidence-owner failure.
    ///
    /// Selected values cannot outlive the actual assessment:
    /// ```compile_fail
    /// use mdoc_core::ReturnedDisclosure;
    /// use mdoc_mdl::{MdlBatchAssessment, ProfileError};
    /// fn escape(
    ///     assessment: MdlBatchAssessment<'_>,
    /// ) -> Result<Vec<ReturnedDisclosure<'static>>, ProfileError> {
    ///     Ok(assessment.disclosures(0)?.collect())
    /// }
    /// ```
    pub fn disclosures(
        &self,
        association_index: usize,
    ) -> Result<impl Iterator<Item = mdoc_core::ReturnedDisclosure<'_>>, crate::ProfileError> {
        let mask = self
            .selected
            .get(association_index)
            .ok_or(crate::MdlErrorReason::ProviderContract)?;
        let association = self
            .authentication
            .associations()
            .nth(association_index)
            .ok_or(crate::MdlErrorReason::ProviderContract)?;
        Ok(association
            .source()
            .disclosures()
            .zip(mask.iter())
            .filter_map(|(field, selected)| selected.then_some(field)))
    }
    /// Transfer the guarded generated summary for SDK encoding. This loses the
    /// sealed proof capability; editing a summary can never construct an acceptance.
    #[must_use]
    pub fn into_protobuf(self) -> BatchAcceptanceOutcome {
        self.outcome
    }
    /// Obtain one sealed whole-batch acceptance, only after every selected instance
    /// covers its fields and satisfies the explicit age and response-size policy.
    #[must_use]
    pub fn accepted(&self) -> Option<AcceptedMdlBatch<'_>> {
        (self.outcome.disposition.as_known() == Some(BatchAcceptanceDisposition::Accepted))
            .then_some(AcceptedMdlBatch { assessment: self })
    }
}
impl core::fmt::Debug for MdlBatchAssessment<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlBatchAssessment(REDACTED)")
    }
}
/// Whole selected batch accepted under its retained explicit local policy.
/// This borrows the actual assessment; a caller cannot construct it from Protobuf.
///
/// ```compile_fail
/// use mdoc_mdl::{AcceptedMdlBatch, MdlBatchAssessment};
/// fn forge<'a>(assessment: &'a MdlBatchAssessment<'a>) -> AcceptedMdlBatch<'a> {
///     AcceptedMdlBatch { assessment }
/// }
/// ```
///
/// ```compile_fail
/// use mdoc_mdl::{AcceptedMdlBatch, MdlBatchAssessment};
/// fn invalid<'a>(assessment: MdlBatchAssessment<'a>) -> Option<AcceptedMdlBatch<'a>> {
///     assessment.accepted()
/// }
/// ```
pub struct AcceptedMdlBatch<'a> {
    assessment: &'a MdlBatchAssessment<'a>,
}
impl ZeroizeOnDrop for AcceptedMdlBatch<'_> {}
impl<'a> AcceptedMdlBatch<'a> {
    /// Borrow original request/routes, actual profile/session proofs and policy.
    #[must_use]
    pub const fn assessment(&self) -> &'a MdlBatchAssessment<'a> {
        self.assessment
    }
}
impl core::fmt::Debug for AcceptedMdlBatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AcceptedMdlBatch(REDACTED)")
    }
}
