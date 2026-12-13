// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;
/// Fixed age-witness context and original-target failures without disclosed data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum AgeBindingErrorReason {
    /// mDL view and generic match refer to different actual document objects.
    #[error("mDL age binding context mismatch")]
    ContextMismatch,
    /// This indexed request contains no selected or declared alternative age target.
    #[error("mDL request has no age target")]
    NoAgeTargets,
    /// The selected original target is not an ISO namespace age attestation.
    #[error("mDL target is not an ISO age attestation")]
    NotAgeTarget,
    /// Requested namespace index is outside its actual array.
    #[error("mDL age namespace index out of range")]
    NamespaceIndex,
    /// Requested element index is outside its original namespace.
    #[error("mDL age element index out of range")]
    ElementIndex,
    /// This original document request declared no alternative rules.
    #[error("mDL age alternatives absent")]
    AlternativesAbsent,
    /// Alternative rule index is outside the actual original array.
    #[error("mDL age alternative rule index out of range")]
    RuleIndex,
    /// Alternative set index is outside the selected original rule.
    #[error("mDL age alternative set index out of range")]
    SetIndex,
    /// Alternative member index is outside the actual selected set.
    #[error("mDL age alternative member index out of range")]
    MemberIndex,
}
