// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Selected route semantics, mandatory cases, overlap and original owner checks.
#[path = "support/create_request_coverage.rs"]
mod support;
use mdoc_core::{
    DeviceRequestPlan, DocumentRequestId as Id, DocumentSet, IsoEncodingProfile as Encoding,
    RequestPlanProfile as Profile, RequestUseCase, UnverifiedDeviceResponse,
    UseCaseRequirement as Requirement, encode_device_request, match_document_disclosures,
};
use mdoc_verifier::{
    RequestCoverageDisposition as State, RequestCoverageErrorReason as Reason,
    RequestCoveragePolicy as Policy, ResponseReusePolicy as Reuse,
    UnspecifiedMultiplicity as Multiplicity, UseCaseSelection, VerificationError,
    VerificationErrorReason, evaluate_request_coverage,
};
use support::{TestError, document, response, with_plan};
const POLICY: Policy = Policy {
    unspecified_multiplicity: Multiplicity::SingleDocument,
    response_reuse: Reuse::Forbid,
};
fn failure<T>(result: Result<T, VerificationError>, reason: Reason) {
    assert_eq!(
        result.err().map(VerificationError::reason),
        Some(VerificationErrorReason::RequestCoverage(reason))
    );
}
#[test]
fn exhaustive_small_graph_preserves_mandatory_at_least_one_and_mapping_rules()
-> Result<(), TestError> {
    let zero = [Id::new(0)];
    let both = [Id::new(1), Id::new(2)];
    let one = [Id::new(1)];
    let two = [Id::new(2)];
    let primary = [DocumentSet::new(&zero)?, DocumentSet::new(&both)?];
    let optional = [DocumentSet::new(&one)?, DocumentSet::new(&two)?];
    for first_mandatory in [false, true] {
        let cases = [
            RequestUseCase::new(
                if first_mandatory {
                    Requirement::Mandatory
                } else {
                    Requirement::Optional
                },
                &primary,
                None,
            )?,
            RequestUseCase::new(Requirement::Optional, &optional, None)?,
        ];
        with_plan(Profile::Edition2Draft, 3, &["x"], |base| {
            let plan = DeviceRequestPlan::new(base.profile(), base.documents(), Some(&cases))?;
            let request = encode_device_request::<4096>(&plan)?;
            for returned_mask in 0..8u8 {
                let returned_ids = (0..3u8)
                    .filter(|id| returned_mask & (1 << id) != 0)
                    .collect::<Vec<_>>();
                let raw = returned_ids
                    .iter()
                    .map(|_| document("example.id", &[], &[("n", "x", b"\xf4")], None))
                    .collect::<Result<Vec<_>, _>>()?;
                let bytes = response(&raw, "1.1")?;
                let parsed = UnverifiedDeviceResponse::parse::<4096>(
                    bytes.as_bytes(),
                    Encoding::Edition2Draft,
                )?;
                let docs = parsed
                    .documents()?
                    .map(|v| v.collect::<Result<Vec<_>, _>>())
                    .transpose()?
                    .unwrap_or_default();
                let matches = docs
                    .iter()
                    .zip(&returned_ids)
                    .map(|(doc, id)| {
                        match_document_disclosures(&request, Id::new(u64::from(*id)), doc)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let associations = matches.iter().collect::<Vec<_>>();
                for first in [None, Some(0usize), Some(1)] {
                    for second in [None, Some(0usize), Some(1)] {
                        let selections = [
                            first
                                .map(|set| UseCaseSelection::new(&request, 0, set))
                                .transpose()?,
                            second
                                .map(|set| UseCaseSelection::new(&request, 1, set))
                                .transpose()?,
                        ]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>();
                        let result = evaluate_request_coverage(
                            &request,
                            &parsed,
                            &associations,
                            &selections,
                            POLICY,
                        )?;
                        let required = first.map_or(0, |i| if i == 0 { 1u8 } else { 6 })
                            | second.map_or(0, |i| if i == 0 { 2u8 } else { 4 });
                        let extra = returned_mask & !required;
                        let missing_mandatory = first_mandatory && first.is_none();
                        let expected = if extra != 0 {
                            State::MappingIncomplete
                        } else if required & returned_mask != required
                            || missing_mandatory
                            || selections.is_empty()
                        {
                            State::Uncovered
                        } else {
                            State::Covered
                        };
                        assert_eq!(result.disposition(), expected);
                        assert_eq!(
                            result.missing_mandatory_use_cases(),
                            usize::from(missing_mandatory)
                        );
                        assert_eq!(
                            result.unselected_association_count(),
                            usize::try_from(extra.count_ones()).map_err(|_| TestError::Missing)?
                        );
                        assert_eq!(result.unassigned_document_count(), 0);
                        for item in result.documents() {
                            let id = u8::try_from(item.request_id().value())
                                .map_err(|_| TestError::Missing)?;
                            assert_eq!(item.required(), required & (1 << id) != 0);
                        }
                    }
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}
#[test]
fn shared_requests_across_mandatory_cases_and_incidental_sets_are_not_xor() -> Result<(), TestError>
{
    let a = [Id::new(0)];
    let b = [Id::new(1), Id::new(2)];
    let sets = [DocumentSet::new(&a)?, DocumentSet::new(&b)?];
    let cases = [
        RequestUseCase::new(Requirement::Mandatory, &sets, None)?,
        RequestUseCase::new(Requirement::Mandatory, &sets, None)?,
    ];
    with_plan(Profile::Edition2Draft, 3, &["x"], |base| {
        let plan = DeviceRequestPlan::new(base.profile(), base.documents(), Some(&cases))?;
        let request = encode_device_request::<4096>(&plan)?;
        for same_route in [false, true] {
            let count = if same_route { 1 } else { 3 };
            let raw = (0..count)
                .map(|_| document("example.id", &[], &[("n", "x", b"\xf4")], None))
                .collect::<Result<Vec<_>, _>>()?;
            let bytes = response(&raw, "1.0")?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
            let docs = parsed
                .documents()?
                .ok_or(TestError::Missing)?
                .collect::<Result<Vec<_>, _>>()?;
            let matches = docs
                .iter()
                .enumerate()
                .map(|(i, doc)| {
                    match_document_disclosures(
                        &request,
                        Id::new(
                            u64::try_from(i).map_err(|_| mdoc_core::ErrorReason::LengthOverflow)?,
                        ),
                        doc,
                    )
                })
                .collect::<Result<Vec<_>, mdoc_core::ReaderError>>()?;
            let refs = matches.iter().collect::<Vec<_>>();
            let selections = [
                UseCaseSelection::new(&request, 0, 0)?,
                UseCaseSelection::new(&request, 1, usize::from(!same_route))?,
            ];
            let result = evaluate_request_coverage(&request, &parsed, &refs, &selections, POLICY)?;
            assert_eq!(result.disposition(), State::Covered);
            assert_eq!(result.missing_mandatory_use_cases(), 0);
            assert!(core::ptr::eq(
                result.selections().as_ptr(),
                selections.as_ptr()
            ));
            assert_eq!(
                result.selections()[1].document_set_index(),
                usize::from(!same_route)
            );
            assert!(core::ptr::eq(selections[0].request(), &request));
            assert!(core::ptr::eq(selections[0].use_case(), &cases[0]));
            assert!(core::ptr::eq(selections[0].document_set(), &sets[0]));
            assert_eq!(format!("{:?}", selections[0]), "UseCaseSelection(REDACTED)");
        }
        Ok(())
    })
}
#[test]
fn selection_indices_duplicates_foreign_owners_and_count_caps_have_fixed_reasons()
-> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["x"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        failure(
            UseCaseSelection::new(&request, 0, 0),
            Reason::UseCasesAbsent,
        );
        Ok(())
    })?;
    let ids = [Id::new(0)];
    let sets = [DocumentSet::new(&ids)?];
    let cases = [RequestUseCase::new(Requirement::Mandatory, &sets, None)?];
    with_plan(Profile::Edition2Draft, 1, &["x"], |base| {
        let plan = DeviceRequestPlan::new(base.profile(), base.documents(), Some(&cases))?;
        let request = encode_device_request::<4096>(&plan)?;
        let other = encode_device_request::<4096>(&plan)?;
        failure(
            UseCaseSelection::new(&request, usize::MAX, 0),
            Reason::UseCaseIndex,
        );
        failure(
            UseCaseSelection::new(&request, 0, usize::MAX),
            Reason::DocumentSetIndex,
        );
        let bytes = response(&[], "1.0")?;
        let parsed =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        let foreign = [UseCaseSelection::new(&other, 0, 0)?];
        failure(
            evaluate_request_coverage(&request, &parsed, &[], &foreign, POLICY),
            Reason::ContextMismatch,
        );
        let duplicates = [
            UseCaseSelection::new(&request, 0, 0)?,
            UseCaseSelection::new(&request, 0, 0)?,
        ];
        failure(
            evaluate_request_coverage(&request, &parsed, &[], &duplicates, POLICY),
            Reason::DuplicateUseCase,
        );
        let over = (0..17)
            .map(|_| UseCaseSelection::new(&request, 0, 0))
            .collect::<Result<Vec<_>, _>>()?;
        failure(
            evaluate_request_coverage(&request, &parsed, &[], &over, POLICY),
            Reason::ResourceLimit,
        );
        Ok(())
    })
}
#[test]
fn maximum_selected_case_count_is_supported_without_repeating_associations() -> Result<(), TestError>
{
    let ids = [Id::new(0)];
    let sets = [DocumentSet::new(&ids)?];
    let cases = (0..16)
        .map(|_| RequestUseCase::new(Requirement::Mandatory, &sets, None))
        .collect::<Result<Vec<_>, _>>()?;
    with_plan(Profile::Edition2Draft, 1, &["x"], |base| {
        let plan = DeviceRequestPlan::new(base.profile(), base.documents(), Some(&cases))?;
        let request = encode_device_request::<4096>(&plan)?;
        let bytes = response(
            &[document("example.id", &[], &[("n", "x", b"\xf4")], None)?],
            "1.0",
        )?;
        let parsed =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let matched = match_document_disclosures(&request, Id::new(0), &doc)?;
        let refs = [&matched];
        let selected = (0..16)
            .map(|i| UseCaseSelection::new(&request, i, 0))
            .collect::<Result<Vec<_>, _>>()?;
        let coverage = evaluate_request_coverage(&request, &parsed, &refs, &selected, POLICY)?;
        assert_eq!(coverage.disposition(), State::Covered);
        assert_eq!(coverage.selections().len(), 16);
        assert_eq!(coverage.associations().len(), 1);
        Ok(())
    })
}
