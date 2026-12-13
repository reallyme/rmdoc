// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::evaluate_age::AgeIntervalAccumulator;
use crate::{AgeConclusion, MdlDocument, MdlError, MdlErrorReason};
use mdoc_core::{
    ElementIdentifier, Namespace, RequestedElement, ReturnedDisclosure, UnverifiedDisclosureMatch,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct AgeCandidate {
    pub(crate) disclosure_position: usize,
    pub(crate) threshold: u8,
    pub(crate) answer: bool,
}
/// Original location of a query about the credential subject's age.
/// Copying these public array indices copies no identity data or claim bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MdlAgeTargetRoute {
    /// An exact original requested namespace/element pair.
    Requested {
        /// Original namespace-array index.
        namespace_index: usize,
        /// Original element-array index within that namespace.
        element_index: usize,
    },
    /// An exact declared alternative member; all members still require coverage.
    Alternative {
        /// Original source-rule index.
        rule_index: usize,
        /// Original preferred-set index within that rule.
        set_index: usize,
        /// Original member index within that set.
        member_index: usize,
    },
}
/// Protected once-scanned age candidates retaining actual request/document owners.
/// This is unverified selective-disclosure inference, not an authenticated age,
/// nearest-stored-claim proof, completed alternative set or accepted credential.
///
/// ```compile_fail
/// use mdoc_core::UnverifiedDisclosureMatch;
/// use mdoc_mdl::{MdlDocument, MdlError, UnverifiedMdlAgeMatch, match_mdl_age_disclosures};
/// fn invalid<'a>(
///     coverage: UnverifiedDisclosureMatch<'a>,
///     mdl: &'a MdlDocument<'a>,
/// ) -> Result<UnverifiedMdlAgeMatch<'a>, MdlError> {
///     match_mdl_age_disclosures(&coverage, mdl)
/// }
/// ```
pub struct UnverifiedMdlAgeMatch<'a> {
    pub(crate) coverage: &'a UnverifiedDisclosureMatch<'a>,
    pub(crate) mdl: &'a MdlDocument<'a>,
    pub(crate) candidates: Vec<AgeCandidate>,
    pub(crate) interval: AgeIntervalAccumulator,
}
// Candidate/interval owned scalar data clears on every exit; original identifier
// and value bytes remain borrowed through the actual protected source owners.
impl ZeroizeOnDrop for UnverifiedMdlAgeMatch<'_> {}
impl<'a> UnverifiedMdlAgeMatch<'a> {
    /// Borrow the actual generic match, including original plan and metadata.
    #[must_use]
    pub const fn disclosure_match(&self) -> &'a UnverifiedDisclosureMatch<'a> {
        self.coverage
    }
    /// Borrow the actual parsed mDL view; source/profile checks remain in that model.
    #[must_use]
    pub const fn mdl_document(&self) -> &'a MdlDocument<'a> {
        self.mdl
    }
    /// Count disclosed ISO age statements, not undisclosed stored attestations.
    #[must_use]
    pub fn returned_attestation_count(&self) -> usize {
        self.candidates.len()
    }
    /// Report the normative SHOULD recommendation without inventing a hard limit.
    #[must_use]
    pub fn returned_recommendation_exceeded(&self) -> bool {
        self.candidates.len() > crate::match_mdl_age::RECOMMENDED_RETURNED_AGES
    }
}
/// One original requested/alternative age target and its safe disclosed witness.
/// Negative answers cover the question but never establish a positive age claim.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MdlAgeBinding<'a> {
    #[zeroize(skip)]
    pub(crate) owner: &'a UnverifiedMdlAgeMatch<'a>,
    #[zeroize(skip)]
    pub(crate) source: &'a RequestedElement<'a>,
    #[zeroize(skip)]
    pub(crate) namespace: &'a Namespace,
    #[zeroize(skip)]
    pub(crate) identifier: &'a ElementIdentifier,
    #[zeroize(skip)]
    pub(crate) route: MdlAgeTargetRoute,
    pub(crate) threshold: u8,
    pub(crate) candidate: Option<usize>,
}
impl<'a> MdlAgeBinding<'a> {
    /// Borrow the immutable actual age-match owner and its protected input context.
    #[must_use]
    pub const fn owner(&self) -> &'a UnverifiedMdlAgeMatch<'a> {
        self.owner
    }
    /// Borrow the original requested source and its own retention intention.
    /// For an alternative, this is its source field rather than the alternative name.
    #[must_use]
    pub const fn source_selection(&self) -> &'a RequestedElement<'a> {
        self.source
    }
    /// Borrow the actual original target namespace.
    #[must_use]
    pub const fn target_namespace(&self) -> &'a Namespace {
        self.namespace
    }
    /// Borrow the actual original direct/alternative target identifier.
    #[must_use]
    pub const fn target_identifier(&self) -> &'a ElementIdentifier {
        self.identifier
    }
    /// Return the original public query-route indices, not a response index.
    #[must_use]
    pub const fn route(&self) -> MdlAgeTargetRoute {
        self.route
    }
    /// Return only safe issuance/validFrom-time inference; no present-day aging.
    /// # Errors
    /// Return a fixed contract failure if witness and existing interval inference disagree.
    pub fn conclusion(&self) -> Result<AgeConclusion, MdlError> {
        let conclusion = self.owner.interval.conclusion(self.threshold)?;
        let expected = match self.candidate {
            None => AgeConclusion::Undetermined,
            Some(index) => {
                if self
                    .owner
                    .candidates
                    .get(index)
                    .ok_or(MdlErrorReason::ProviderContract)?
                    .answer
                {
                    AgeConclusion::AtLeastRequested
                } else {
                    AgeConclusion::BelowRequested
                }
            }
        };
        if conclusion != expected {
            return Err(MdlErrorReason::ProviderContract.into());
        }
        Ok(conclusion)
    }
    /// Borrow the exact original value and signing container for the chosen witness.
    /// None is non-disclosure/undetermined, not false. This is not authentication.
    /// # Errors
    /// Return a fixed internal receipt-contract failure without input material.
    pub fn witness(&self) -> Result<Option<ReturnedDisclosure<'_>>, MdlError> {
        self.candidate
            .map(|index| {
                let candidate = self
                    .owner
                    .candidates
                    .get(index)
                    .ok_or(MdlErrorReason::ProviderContract)?;
                self.owner
                    .coverage
                    .disclosures()
                    .nth(candidate.disclosure_position)
                    .ok_or(MdlErrorReason::ProviderContract.into())
            })
            .transpose()
    }
}
impl core::fmt::Debug for UnverifiedMdlAgeMatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedMdlAgeMatch(REDACTED)")
    }
}
impl core::fmt::Debug for MdlAgeBinding<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MdlAgeBinding(REDACTED)")
    }
}
