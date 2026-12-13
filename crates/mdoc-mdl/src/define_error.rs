// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::ReaderError;
use thiserror::Error;

/// Fixed mDL interpretation failures; never carries credential values.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum MdlErrorReason {
    /// Original age-target/witness association failed.
    #[error("mDL age binding failed: {0}")]
    AgeBinding(crate::AgeBindingErrorReason),
    /// Protected interpretation metadata could not reserve its bounded allocation.
    #[error("mDL allocation failed")]
    AllocationFailed,
    /// The response document is not the exact ISO mDL document type.
    #[error("incorrect mDL document type")]
    DocumentType,
    /// An 2021 Table 5 element was returned in the device-signed carrier.
    #[error("mDL attribute signed source is not permitted")]
    DisallowedSignedSource,
    /// Disclosed regional indicators contradict another disclosed value.
    #[error("contradictory mDL profile attributes")]
    ContradictoryAttributes,
    /// A qualified attribute occurs in both signed sources.
    #[error("ambiguous mDL attribute source")]
    DuplicateAttribute,
    /// Shared ISO encoding or input resource validation failed.
    #[error("mdoc input rejected: {0}")]
    Wire(ReaderError),
    /// A validated codec receipt contradicted its public contract.
    #[error("mdoc value provider contract failed")]
    ProviderContract,
    /// A semantic field had the wrong CBOR major type.
    #[error("mDL value has incorrect type")]
    IncorrectType,
    /// An attribute is not part of the selected known vocabulary.
    #[error("unsupported mDL attribute")]
    UnsupportedAttribute,
    /// An ISO-defined closed structure contains an unexpected field.
    #[error("unexpected mDL structure field")]
    UnexpectedField,
    /// A required structure member is absent, distinct from non-disclosure.
    #[error("missing mDL structure field")]
    MissingField,
    /// A text value violates the selected character/length restrictions.
    #[error("invalid mDL text")]
    InvalidText,
    /// A country or jurisdiction code violates its lexical contract.
    #[error("invalid mDL country or jurisdiction code")]
    InvalidCountry,
    /// The value is not one of the selected profile's defined choices.
    #[error("invalid mDL coded value")]
    InvalidCode,
    /// A calendar date, timestamp or ISO-specific date representation is invalid.
    #[error("invalid mDL date")]
    InvalidDate,
    /// Valid leap-second text cannot be projected losslessly into Unix seconds.
    #[error("mDL leap second requires temporal policy")]
    LeapSecondPolicyRequired,
    /// A date-only value cannot be treated as an instant without timezone policy.
    #[error("mDL date requires calendar policy")]
    DateIsNotInstant,
    /// An optional code collection was present but empty.
    #[error("empty mDL code collection")]
    EmptyCodes,
    /// A category has an expiry preceding its issue date.
    #[error("invalid mDL privilege date interval")]
    InvalidDateInterval,
    /// A local work/count bound was exceeded; not an ISO data limit.
    #[error("mDL resource limit exceeded")]
    ResourceLimit,
    /// A checked local counter or conversion failed.
    #[error("mDL arithmetic limit exceeded")]
    LengthOverflow,
    /// The age identifier does not use exactly two decimal digits.
    #[error("invalid mDL age threshold")]
    InvalidAgeThreshold,
    /// Disclosed age statements cannot all be true at the same evaluation point.
    #[error("contradictory mDL age attestations")]
    ContradictoryAge,
    /// The ISO request exceeds the permitted two age thresholds.
    #[error("too many mDL age thresholds requested")]
    TooManyAgeRequests,
    /// Requested retention lacks the explicit selected lawful basis.
    #[error("mDL retention is not authorized")]
    RetentionNotAuthorized,
    /// The same threshold was supplied twice.
    #[error("duplicate mDL age threshold")]
    DuplicateAge,
}

/// Allocation-free domain error, safe to map to stable FFI statuses.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct MdlError {
    reason: MdlErrorReason,
}
impl MdlError {
    /// Obtain the stable failure reason without credential data.
    #[must_use]
    pub const fn reason(self) -> MdlErrorReason {
        self.reason
    }
}
impl From<MdlErrorReason> for MdlError {
    fn from(reason: MdlErrorReason) -> Self {
        Self { reason }
    }
}
impl From<ReaderError> for MdlError {
    fn from(reason: ReaderError) -> Self {
        MdlErrorReason::Wire(reason).into()
    }
}

impl From<crate::AgeBindingErrorReason> for MdlError {
    fn from(reason: crate::AgeBindingErrorReason) -> Self {
        MdlErrorReason::AgeBinding(reason).into()
    }
}
