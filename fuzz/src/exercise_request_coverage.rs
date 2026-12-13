// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason as Reason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId as Id, DocumentRequestInfo,
    DocumentRequestOptions, DocumentSet, DocumentType, ElementIdentifier,
    ErrorReason as ReaderReason, IsoEncodingProfile, Namespace, RequestInformation,
    RequestPlanProfile, RequestUseCase, RequestedElement, RequestedIssuerIdentifier,
    RequestedNamespace, ResponseStatus, ResponseWireErrorReason, RetentionIntent,
    UnverifiedDeviceResponse, UnverifiedDisclosureMatch, UseCaseRequirement, VersionErrorReason,
    encode_device_request_with_info, match_document_disclosures,
};
use mdoc_verifier::{
    DocumentCoverageDisposition as DocumentState, RequestCoverageDisposition as State,
    RequestCoverageErrorReason as CoverageReason, RequestCoveragePolicy as Policy,
    ResponseReusePolicy as Reuse, ResponseSizeAssessment as Size,
    UnspecifiedMultiplicity as Multiplicity, UseCaseSelection, VerificationErrorReason,
    evaluate_request_coverage,
};
use std::collections::BTreeSet;

struct OraclePolicy {
    flags: u8,
    unique: Option<bool>,
    limit: Option<u64>,
    cases: bool,
    filter: bool,
}
fn verify(
    request: &mdoc_core::EncodedDeviceRequest<'_>,
    response: &UnverifiedDeviceResponse<'_>,
    matches: &[UnverifiedDisclosureMatch<'_>],
    selected: &[UseCaseSelection<'_>],
    oracle: OraclePolicy,
) -> Result<(), InvariantError> {
    let OraclePolicy {
        flags,
        unique,
        limit,
        cases,
        filter,
    } = oracle;
    let mut refs = matches.iter().collect::<Vec<_>>();
    let duplicate = flags & 32 != 0 && !refs.is_empty();
    if duplicate {
        refs.push(*refs.first().ok_or(Reason::InvalidSchema)?);
    }
    let policy = Policy {
        unspecified_multiplicity: if flags & 4 != 0 {
            Multiplicity::MultipleDocuments
        } else {
            Multiplicity::SingleDocument
        },
        response_reuse: if flags & 2 != 0 {
            Reuse::Allow
        } else {
            Reuse::Forbid
        },
    };
    let result = evaluate_request_coverage(request, response, &refs, selected, policy);
    let mut pairs = BTreeSet::new();
    let mut positions = BTreeSet::new();
    let mut reason = None;
    for matched in &refs {
        let pair = (matched.request_id().value(), matched.document().position());
        if !pairs.insert(pair) {
            reason = Some(CoverageReason::DuplicateAssociation);
            break;
        }
        if !positions.insert(pair.1) && policy.response_reuse == Reuse::Forbid {
            reason = Some(CoverageReason::ResponseReuseRejected);
            break;
        }
    }
    let mut counts = [0usize; 3];
    let mut complete = [0usize; 3];
    for matched in &refs {
        let id =
            usize::try_from(matched.request_id().value()).map_err(|_| Reason::InvalidSchema)?;
        let count = counts.get_mut(id).ok_or(Reason::InvalidSchema)?;
        *count = count.checked_add(1).ok_or(Reason::InvalidSchema)?;
        if matched.uncovered_element_count() == 0 {
            let count = complete.get_mut(id).ok_or(Reason::InvalidSchema)?;
            *count = count.checked_add(1).ok_or(Reason::InvalidSchema)?;
        }
    }
    if reason.is_none()
        && unique.unwrap_or(policy.unspecified_multiplicity == Multiplicity::SingleDocument)
        && counts.iter().any(|v| *v > 1)
    {
        reason = Some(CoverageReason::MultiplicityRejected);
    }
    let major = response.version().compare_major(
        mdoc_core::ProtocolVersion::parse("1.0").map_err(|_| Reason::InvalidSchema)?,
    );
    let expected = if major == core::cmp::Ordering::Greater {
        Some(VerificationErrorReason::Reader(
            ReaderReason::ResponseWire(ResponseWireErrorReason::RequestMajorExceeded).into(),
        ))
    } else if response.version().ensure_supported_major().is_err() {
        Some(VerificationErrorReason::Reader(
            ReaderReason::Version(VersionErrorReason::UnsupportedMajor).into(),
        ))
    } else {
        reason.map(VerificationErrorReason::RequestCoverage)
    };
    if result.as_ref().err().map(|v| v.reason()) != expected {
        return Err(Reason::RejectionReason.into());
    }
    let coverage = match result {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let mut needed = BTreeSet::new();
    let mut chosen = BTreeSet::new();
    if cases {
        for selection in selected {
            chosen.insert(selection.use_case_index());
            match (selection.use_case_index(), selection.document_set_index()) {
                (0, 0) => {
                    needed.insert(0usize);
                }
                (0, 1) => {
                    needed.extend([1, 2]);
                }
                (1, 0) => {
                    needed.insert(1);
                }
                (1, 1) => {
                    needed.insert(2);
                }
                _ => return Err(Reason::InvalidSchema.into()),
            }
        }
    } else {
        needed.extend([0, 1, 2]);
    }
    let missing = cases && !chosen.contains(&0);
    let mut unselected = 0usize;
    for matched in &refs {
        let id =
            usize::try_from(matched.request_id().value()).map_err(|_| Reason::InvalidSchema)?;
        if !needed.contains(&id) {
            unselected = unselected.checked_add(1).ok_or(Reason::InvalidSchema)?;
        }
    }
    let unassigned = response
        .document_count()
        .checked_sub(positions.len())
        .ok_or(Reason::InvalidSchema)?;
    let uncovered = needed
        .iter()
        .any(|i| counts[*i] == 0 || complete[*i] != counts[*i]);
    let state = if response.status() != ResponseStatus::NormalProcessing {
        State::PeerReportedFailure
    } else if unassigned > 0 || unselected > 0 {
        State::MappingIncomplete
    } else if missing || uncovered || (cases && chosen.is_empty()) {
        State::Uncovered
    } else if filter {
        State::PendingIssuerFilters
    } else {
        State::Covered
    };
    if coverage.disposition() != state
        || coverage.missing_mandatory_use_cases() != usize::from(missing)
        || coverage.unassigned_document_count() != unassigned
        || coverage.unselected_association_count() != unselected
        || !core::ptr::eq(coverage.request(), request)
        || !core::ptr::eq(coverage.response(), response)
    {
        return Err(Reason::BytePreservation.into());
    }
    for document in coverage.documents() {
        let id =
            usize::try_from(document.request_id().value()).map_err(|_| Reason::InvalidSchema)?;
        let state = if counts[id] == 0 || complete[id] != counts[id] {
            DocumentState::Uncovered
        } else if filter {
            DocumentState::PendingIssuerFilter
        } else {
            DocumentState::Covered
        };
        let size = match limit {
            None => Size::Unspecified,
            Some(v)
                if u64::try_from(response.as_encoded().len())
                    .map_err(|_| Reason::InvalidSchema)?
                    <= v =>
            {
                Size::WithinHint
            }
            Some(_) => Size::ExceedsHint,
        };
        if document.disposition() != state
            || document.associated_document_count() != counts[id]
            || document.complete_document_count() != complete[id]
            || document.required() != needed.contains(&id)
            || document.response_size_assessment() != size
            || !core::ptr::eq(document.owner(), &coverage)
        {
            return Err(Reason::BytePreservation.into());
        }
    }
    Ok(())
}

/// Exercise explicit batch graphs over arbitrary response bytes and policy selectors.
/// Four selector bytes precede the response: flags, metadata/index rotation, two routes.
/// # Errors
/// Return a fixed owner, accounting, disposition or rejection invariant failure.
pub fn exercise_request_coverage(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() < 4 || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let flags = input[0];
    let bytes = input.get(4..).ok_or(Reason::InvalidSchema)?;
    crate::exercise_device_response(bytes)?;
    let draft = flags & 1 != 0;
    let cases = draft && flags & 8 != 0;
    let profile = if draft {
        RequestPlanProfile::Edition2Draft
    } else {
        RequestPlanProfile::Iso2021
    };
    let encoding = if draft {
        IsoEncodingProfile::Edition2Draft
    } else {
        IsoEncodingProfile::Iso2021
    };
    let response = match UnverifiedDeviceResponse::parse::<4096>(bytes, encoding) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let kind = DocumentType::new("example.id").map_err(|_| Reason::InvalidSchema)?;
    let ns = Namespace::new("n").map_err(|_| Reason::InvalidSchema)?;
    let id = ElementIdentifier::new("x").map_err(|_| Reason::InvalidSchema)?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [RequestedNamespace::new(&ns, &elements).map_err(|_| Reason::InvalidSchema)?];
    let documents = (0..3)
        .map(|_| DisclosureRequest::new(&kind, &groups))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Reason::InvalidSchema)?;
    let zero = [Id::new(0)];
    let both = [Id::new(1), Id::new(2)];
    let one = [Id::new(1)];
    let two = [Id::new(2)];
    let first = [
        DocumentSet::new(&zero).map_err(|_| Reason::InvalidSchema)?,
        DocumentSet::new(&both).map_err(|_| Reason::InvalidSchema)?,
    ];
    let second = [
        DocumentSet::new(&one).map_err(|_| Reason::InvalidSchema)?,
        DocumentSet::new(&two).map_err(|_| Reason::InvalidSchema)?,
    ];
    let use_cases = [
        RequestUseCase::new(UseCaseRequirement::Mandatory, &first, None)
            .map_err(|_| Reason::InvalidSchema)?,
        RequestUseCase::new(UseCaseRequirement::Optional, &second, None)
            .map_err(|_| Reason::InvalidSchema)?,
    ];
    let plan = DeviceRequestPlan::new(profile, &documents, cases.then_some(use_cases.as_slice()))
        .map_err(|_| Reason::InvalidSchema)?;
    let unique = if draft {
        match (input[1] >> 4) % 3 {
            0 => None,
            1 => Some(false),
            _ => Some(true),
        }
    } else {
        None
    };
    let limit = (draft && flags & 64 != 0).then_some(u64::from(input[1]));
    let filter = draft && flags & 128 != 0;
    let issuer = [RequestedIssuerIdentifier::new(b"synthetic").map_err(|_| Reason::InvalidSchema)?];
    let mut information = Vec::new();
    if unique.is_some() || limit.is_some() || filter {
        for id in 0..3 {
            information.push(
                DocumentRequestInfo::new(
                    &plan,
                    Id::new(id),
                    DocumentRequestOptions {
                        issuer_identifiers: filter.then_some(issuer.as_slice()),
                        unique_document_set_required: unique,
                        maximum_response_size: limit,
                        ..DocumentRequestOptions::default()
                    },
                )
                .map_err(|_| Reason::InvalidSchema)?,
            );
        }
    }
    let information =
        RequestInformation::new(&plan, &information, None).map_err(|_| Reason::InvalidSchema)?;
    let request =
        encode_device_request_with_info::<4096>(&information).map_err(|_| Reason::InvalidSchema)?;
    let mut selected = Vec::new();
    if cases {
        for (index, route) in input
            .get(2..4)
            .ok_or(Reason::InvalidSchema)?
            .iter()
            .enumerate()
        {
            let route = usize::from(*route % 3);
            if route > 0 {
                selected.push(
                    UseCaseSelection::new(
                        &request,
                        index,
                        route.checked_sub(1).ok_or(Reason::InvalidSchema)?,
                    )
                    .map_err(|_| Reason::InvalidSchema)?,
                );
            }
        }
    }
    let docs = response
        .documents()
        .map_err(|_| Reason::InvalidSchema)?
        .map(|v| v.collect::<Result<Vec<_>, _>>())
        .transpose()
        .map_err(|_| Reason::InvalidSchema)?
        .unwrap_or_default();
    let mut matches = Vec::new();
    for doc in &docs {
        let rotation = doc
            .position()
            .checked_add(usize::from(input[1] & 15))
            .ok_or(Reason::InvalidSchema)?
            % 3;
        for id in 0..3usize {
            if flags & 16 == 0 && id != rotation {
                continue;
            }
            if let Ok(matched) = match_document_disclosures(
                &request,
                Id::new(u64::try_from(id).map_err(|_| Reason::InvalidSchema)?),
                doc,
            ) {
                matches.push(matched);
            }
        }
    }
    verify(
        &request,
        &response,
        &matches,
        &selected,
        OraclePolicy {
            flags,
            unique,
            limit,
            cases,
            filter,
        },
    )
}
