// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DocumentRequestId, DocumentSet, MAX_DOCUMENT_SET_REFERENCES, MAX_PURPOSE_HINTS,
    MAX_REQUEST_PLAN_REFERENCES, MAX_REQUEST_PLAN_USE_CASES, MAX_USE_CASE_DOCUMENT_SETS,
    PurposeCode, PurposeHint, RequestUseCase, StandardPurposeHint, UseCaseRequirement,
};

use crate::RequestError;
use crate::create_selection::collect_bounded;
use crate::define_request_error::from_core;
use crate::v1::custom_purpose::Code;
use crate::v1::purpose_hint::Kind;
use crate::v1::{
    PurposeHint as Hint, RequestErrorReason as Reason, StandardPurpose, UseCaseRequirement as Mode,
    UseCases,
};

type CaseIds = Vec<Vec<DocumentRequestId>>;
type CaseHints<'a> = Option<Vec<PurposeHint<'a>>>;

fn purpose(hint: &Hint) -> Result<PurposeHint<'_>, RequestError> {
    match &hint.kind {
        Some(Kind::Standard(purpose)) => {
            let standard = match purpose.as_known() {
                Some(StandardPurpose::IdentityVerification) => {
                    StandardPurposeHint::IdentityVerification
                }
                Some(StandardPurpose::DrivingPrivilegeVerification) => {
                    StandardPurposeHint::DrivingPrivilegeVerification
                }
                Some(StandardPurpose::AgeVerification) => StandardPurposeHint::AgeVerification,
                Some(StandardPurpose::Unspecified) | None => {
                    return Err(Reason::InvalidMetadata.into());
                }
            };
            Ok(PurposeHint::standard(standard))
        }
        Some(Kind::Custom(custom)) => {
            let code = match &custom.code {
                Some(Code::UnsignedArgument(argument)) => PurposeCode::unsigned(*argument),
                Some(Code::NegativeArgument(argument)) => PurposeCode::negative(*argument),
                None => return Err(Reason::InvalidMetadata.into()),
            };
            PurposeHint::custom(&custom.controller, code).map_err(from_core)
        }
        None => Err(Reason::InvalidMetadata.into()),
    }
}

pub(crate) struct UseCaseInput<'a> {
    requirement: UseCaseRequirement,
    ids: CaseIds,
    hints: CaseHints<'a>,
}

pub(crate) fn copy_cases(cases: &UseCases) -> Result<Vec<UseCaseInput<'_>>, RequestError> {
    let mut references = 0usize;
    collect_bounded(cases.cases.iter(), MAX_REQUEST_PLAN_USE_CASES, |case| {
        let requirement = match case.requirement.as_known() {
            Some(Mode::Mandatory) => UseCaseRequirement::Mandatory,
            Some(Mode::Optional) => UseCaseRequirement::Optional,
            Some(Mode::Unspecified) | None => return Err(Reason::InvalidSelection.into()),
        };
        let ids = collect_bounded(
            case.document_sets.iter(),
            MAX_USE_CASE_DOCUMENT_SETS,
            |set| {
                references = references
                    .checked_add(set.request_ids.len())
                    .ok_or(Reason::InputLimit)?;
                if references > MAX_REQUEST_PLAN_REFERENCES {
                    return Err(Reason::InputLimit.into());
                }
                collect_bounded(set.request_ids.iter(), MAX_DOCUMENT_SET_REFERENCES, |id| {
                    Ok(DocumentRequestId::new(*id))
                })
            },
        )?;
        let hints = case
            .purpose_hints
            .as_option()
            .map(|hints| collect_bounded(hints.hints.iter(), MAX_PURPOSE_HINTS, purpose))
            .transpose()?;
        Ok(UseCaseInput {
            requirement,
            ids,
            hints,
        })
    })
}

pub(crate) fn borrow_sets<'a>(
    inputs: &'a [UseCaseInput<'a>],
) -> Result<Vec<Vec<DocumentSet<'a>>>, RequestError> {
    collect_bounded(inputs.iter(), MAX_REQUEST_PLAN_USE_CASES, |input| {
        collect_bounded(input.ids.iter(), MAX_USE_CASE_DOCUMENT_SETS, |ids| {
            DocumentSet::new(ids).map_err(from_core)
        })
    })
}

pub(crate) fn bind_cases<'a>(
    case_inputs: &'a [UseCaseInput<'a>],
    sets: &'a [Vec<DocumentSet<'a>>],
) -> Result<Vec<RequestUseCase<'a>>, RequestError> {
    collect_bounded(
        case_inputs.iter().zip(sets),
        MAX_REQUEST_PLAN_USE_CASES,
        |(input, sets)| {
            match input.hints.as_deref() {
                Some(hints) => {
                    RequestUseCase::new_with_purpose_hints(input.requirement, sets, hints)
                }
                None => RequestUseCase::new(input.requirement, sets, None),
            }
            .map_err(from_core)
        },
    )
}
