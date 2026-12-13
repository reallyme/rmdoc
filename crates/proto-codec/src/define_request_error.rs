// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    ElementAlternativesErrorReason as Alternatives, ErrorReason as CoreReason, ReaderError,
    RequestErrorReason as Selection, RequestInfoErrorReason as Information,
    RequestPlanErrorReason as Plan, WireErrorReason,
};
use thiserror::Error;

use crate::v1::RequestErrorReason as Reason;

/// Request-encoding failure with a stable, non-sensitive Protobuf reason.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("reader SDK request encoding failed ({reason:?})")]
pub struct RequestError {
    reason: Reason,
}

impl RequestError {
    /// Return the reason used by the serialized SDK outcome.
    #[must_use]
    pub const fn reason(self) -> Reason {
        self.reason
    }
}

impl From<Reason> for RequestError {
    fn from(reason: Reason) -> Self {
        Self { reason }
    }
}

pub(crate) fn from_core(error: ReaderError) -> RequestError {
    let reason = match error.reason() {
        CoreReason::AllocationFailed => Reason::AllocationFailed,
        CoreReason::RequestEncoding(_) => Reason::OutputLimit,
        CoreReason::InputTooLarge
        | CoreReason::IdentifierTooLong
        | CoreReason::Wire(WireErrorReason::ResourceLimit)
        | CoreReason::LengthOverflow
        | CoreReason::Request(
            Selection::TooManyNamespaces
            | Selection::TooManyElements
            | Selection::TooManyTotalElements,
        )
        | CoreReason::RequestPlan(
            Plan::TooManyDocuments
            | Plan::TooManyTotalElements
            | Plan::TooManyUseCases
            | Plan::TooManyDocumentSets
            | Plan::TooManyDocumentReferences
            | Plan::TooManyTotalReferences,
        )
        | CoreReason::ElementAlternatives(
            Alternatives::TooManyElements
            | Alternatives::TooManyAlternatives
            | Alternatives::TooManyRules
            | Alternatives::TooManyTotalElements,
        )
        | CoreReason::RequestInfo(
            Information::ResourceLimit
            | Information::IssuerIdentifierLength
            | Information::ExtensionKeyLength,
        ) => Reason::InputLimit,
        CoreReason::RequestPlan(Plan::DraftFeatureNotAllowed)
        | CoreReason::RequestInfo(Information::DraftProfileRequired)
        | CoreReason::ElementAlternatives(Alternatives::DraftProfileRequired) => {
            Reason::IncompatibleProfile
        }
        CoreReason::RequestPlan(
            Plan::DuplicateDocumentReference | Plan::DocumentReferenceOutOfRange,
        )
        | CoreReason::ElementAlternatives(Alternatives::RequestedElementNotSelected) => {
            Reason::InvalidReference
        }
        CoreReason::EmptyIdentifier | CoreReason::Request(_) | CoreReason::RequestPlan(_) => {
            Reason::InvalidSelection
        }
        CoreReason::RequestInfo(_)
        | CoreReason::ElementAlternatives(_)
        | CoreReason::DocumentEncryption(_)
        | CoreReason::Tag24(_)
        | CoreReason::Wire(
            WireErrorReason::MalformedCbor
            | WireErrorReason::InvalidText
            | WireErrorReason::EncodingRule
            | WireErrorReason::DuplicateKey,
        ) => Reason::InvalidMetadata,
        _ => Reason::InternalEncodingFailure,
    };
    reason.into()
}
