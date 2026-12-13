// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Original batch owners, undefined/explicit policies, per-instance and byte hints.
#[path = "support/create_request_coverage.rs"]
mod support;
use mdoc_core::{
    DocumentRequestId as Id, DocumentRequestInfo, DocumentRequestOptions,
    IsoEncodingProfile as Encoding, RequestInformation, RequestPlanProfile as Profile,
    RequestedIssuerIdentifier, UnverifiedDeviceResponse, encode_device_request,
    encode_device_request_with_info, match_document_disclosures,
};
use mdoc_verifier::{
    DocumentCoverageDisposition as DocumentState, RequestCoverageDisposition as State,
    RequestCoverageErrorReason as Reason, RequestCoveragePolicy as Policy,
    ResponseReusePolicy as Reuse, ResponseSizeAssessment as Size,
    UnspecifiedMultiplicity as Multiplicity, UnverifiedRequestCoverage, VerificationError,
    VerificationErrorReason, evaluate_request_coverage,
};
use support::{TestError, document, response, with_plan};
const SINGLE: Policy = Policy {
    unspecified_multiplicity: Multiplicity::SingleDocument,
    response_reuse: Reuse::Forbid,
};
fn failure<T>(result: Result<T, VerificationError>, reason: Reason) {
    assert_eq!(
        result.err().map(VerificationError::reason),
        Some(VerificationErrorReason::RequestCoverage(reason))
    );
}
static_assertions::assert_impl_all!(UnverifiedRequestCoverage<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(UnverifiedRequestCoverage<'static>:Clone,Copy,core::fmt::Display);
static_assertions::assert_not_impl_any!(mdoc_verifier::RequestDocumentCoverage<'static>:Clone,Copy);
#[test]
fn all_request_coverage_retains_actual_reversed_associations_and_original_arrays()
-> Result<(), TestError> {
    for (profile, encoding) in [
        (Profile::Iso2021, Encoding::Iso2021),
        (Profile::Edition2Draft, Encoding::Edition2Draft),
    ] {
        with_plan(profile, 2, &["x"], |plan| {
            let request = encode_device_request::<4096>(plan)?;
            let bytes = response(
                &[
                    document("example.id", &[], &[("n", "x", b"\xf4")], None)?,
                    document("example.id", &[("n", "x", b"\xf6")], &[], None)?,
                ],
                "1.99",
            )?;
            let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), encoding)?;
            let a = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let b = parsed.document_at(1)?.ok_or(TestError::Missing)?;
            let first = match_document_disclosures(&request, Id::new(1), &a)?;
            let second = match_document_disclosures(&request, Id::new(0), &b)?;
            let associations = [&first, &second];
            let coverage =
                evaluate_request_coverage(&request, &parsed, &associations, &[], SINGLE)?;
            assert_eq!(coverage.disposition(), State::Covered);
            assert!(core::ptr::eq(coverage.request(), &request));
            assert!(core::ptr::eq(coverage.response(), &parsed));
            assert!(core::ptr::eq(
                coverage.associations().as_ptr(),
                associations.as_ptr()
            ));
            assert_eq!(coverage.policy(), SINGLE);
            assert_eq!(coverage.missing_mandatory_use_cases(), 0);
            assert_eq!(coverage.unassigned_document_count(), 0);
            assert_eq!(coverage.unselected_association_count(), 0);
            assert_eq!(
                coverage
                    .documents()
                    .map(|v| v.request_id().value())
                    .collect::<Vec<_>>(),
                [0, 1]
            );
            for doc in coverage.documents() {
                assert!(core::ptr::eq(doc.owner(), &coverage));
                assert!(doc.required());
                assert_eq!(doc.associated_document_count(), 1);
                assert_eq!(doc.complete_document_count(), 1);
                assert_eq!(doc.disposition(), DocumentState::Covered);
                assert_eq!(doc.response_size_assessment(), Size::Unspecified);
                assert_eq!(format!("{doc:?}"), "RequestDocumentCoverage(REDACTED)");
            }
            assert_eq!(
                format!("{coverage:?}"),
                "UnverifiedRequestCoverage(REDACTED)"
            );
            Ok(())
        })?;
    }
    Ok(())
}
#[test]
fn empty_normal_reply_and_peer_failure_do_not_succeed_vacuously() -> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["x"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        for (bytes, state) in [
            (
                b"\xa2\x67version\x631.0\x66status\x00".as_slice(),
                State::Uncovered,
            ),
            (
                b"\xa2\x67version\x631.0\x66status\x0a",
                State::PeerReportedFailure,
            ),
        ] {
            let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes, Encoding::Iso2021)?;
            let result = evaluate_request_coverage(&request, &parsed, &[], &[], SINGLE)?;
            assert_eq!(result.disposition(), state);
            assert_eq!(
                result
                    .documents()
                    .next()
                    .ok_or(TestError::Missing)?
                    .disposition(),
                DocumentState::Uncovered
            );
        }
        Ok(())
    })
}
#[test]
fn equal_request_or_response_bytes_do_not_replace_actual_context() -> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["x"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let other_request = encode_device_request::<4096>(plan)?;
        let bytes = response(
            &[document("example.id", &[], &[("n", "x", b"\xf4")], None)?],
            "1.0",
        )?;
        let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
        let other = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let matched = match_document_disclosures(&request, Id::new(0), &doc)?;
        failure(
            evaluate_request_coverage(&other_request, &parsed, &[&matched], &[], SINGLE),
            Reason::ContextMismatch,
        );
        failure(
            evaluate_request_coverage(&request, &other, &[&matched], &[], SINGLE),
            Reason::ContextMismatch,
        );
        let draft =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        failure(
            evaluate_request_coverage(&request, &draft, &[], &[], SINGLE),
            Reason::ProfileMismatch,
        );
        Ok(())
    })
}
#[test]
fn response_aliases_are_duplicate_and_cross_request_reuse_requires_explicit_policy()
-> Result<(), TestError> {
    with_plan(Profile::Iso2021, 2, &["x"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let bytes = response(
            &[document("example.id", &[], &[("n", "x", b"\xf4")], None)?],
            "1.0",
        )?;
        let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let alias = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let first = match_document_disclosures(&request, Id::new(0), &doc)?;
        let duplicate = match_document_disclosures(&request, Id::new(0), &alias)?;
        let second = match_document_disclosures(&request, Id::new(1), &doc)?;
        failure(
            evaluate_request_coverage(&request, &parsed, &[&first, &duplicate], &[], SINGLE),
            Reason::DuplicateAssociation,
        );
        failure(
            evaluate_request_coverage(&request, &parsed, &[&first, &second], &[], SINGLE),
            Reason::ResponseReuseRejected,
        );
        let associations = [&first, &second];
        let policy = Policy {
            response_reuse: Reuse::Allow,
            ..SINGLE
        };
        assert_eq!(
            evaluate_request_coverage(&request, &parsed, &associations, &[], policy)?.disposition(),
            State::Covered
        );
        let one = [&first];
        let incomplete = evaluate_request_coverage(&request, &parsed, &one, &[], policy)?;
        assert_eq!(incomplete.disposition(), State::Uncovered);
        Ok(())
    })
}
#[test]
fn every_assigned_instance_needs_coverage_without_merging_partial_documents()
-> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["x", "y"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        for second_full in [false, true] {
            let returned = if second_full {
                vec![
                    ("n", "x", b"\xf4".as_slice()),
                    ("n", "y", b"\xf6".as_slice()),
                ]
            } else {
                vec![("n", "y", b"\xf6".as_slice())]
            };
            let bytes = response(
                &[
                    document("example.id", &[], &[("n", "x", b"\xf4")], None)?,
                    document("example.id", &[], &returned, None)?,
                ],
                "1.0",
            )?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
            let docs = parsed
                .documents()?
                .ok_or(TestError::Missing)?
                .collect::<Result<Vec<_>, _>>()?;
            let matches = docs
                .iter()
                .map(|d| match_document_disclosures(&request, Id::new(0), d))
                .collect::<Result<Vec<_>, _>>()?;
            let refs = matches.iter().collect::<Vec<_>>();
            let policy = Policy {
                unspecified_multiplicity: Multiplicity::MultipleDocuments,
                ..SINGLE
            };
            let coverage = evaluate_request_coverage(&request, &parsed, &refs, &[], policy)?;
            assert_eq!(coverage.disposition(), State::Uncovered);
            let item = coverage.documents().next().ok_or(TestError::Missing)?;
            assert_eq!(item.associated_document_count(), 2);
            assert_eq!(item.complete_document_count(), usize::from(second_full));
        }
        Ok(())
    })
}
#[test]
fn undefined_false_and_true_cardinality_have_distinct_enforcement() -> Result<(), TestError> {
    with_plan(Profile::Edition2Draft, 1, &["x"], |plan| {
        let bytes = response(
            &[
                document("example.id", &[], &[("n", "x", b"\xf4")], None)?,
                document("example.id", &[], &[("n", "x", b"\xf6")], None)?,
            ],
            "1.0",
        )?;
        let parsed =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        let docs = parsed
            .documents()?
            .ok_or(TestError::Missing)?
            .collect::<Result<Vec<_>, _>>()?;
        for unique in [None, Some(false), Some(true)] {
            let info = unique
                .map(|flag| {
                    DocumentRequestInfo::new(
                        plan,
                        Id::new(0),
                        DocumentRequestOptions {
                            unique_document_set_required: Some(flag),
                            ..DocumentRequestOptions::default()
                        },
                    )
                })
                .transpose()?;
            let info = RequestInformation::new(plan, info.as_slice(), None)?;
            let request = encode_device_request_with_info::<4096>(&info)?;
            let matches = docs
                .iter()
                .map(|d| match_document_disclosures(&request, Id::new(0), d))
                .collect::<Result<Vec<_>, _>>()?;
            let refs = matches.iter().collect::<Vec<_>>();
            for multiplicity in [
                Multiplicity::SingleDocument,
                Multiplicity::MultipleDocuments,
            ] {
                let policy = Policy {
                    unspecified_multiplicity: multiplicity,
                    ..SINGLE
                };
                let result = evaluate_request_coverage(&request, &parsed, &refs, &[], policy);
                if unique == Some(true)
                    || (unique.is_none() && multiplicity == Multiplicity::SingleDocument)
                {
                    failure(result, Reason::MultiplicityRejected);
                } else {
                    assert_eq!(result?.disposition(), State::Covered);
                }
            }
        }
        Ok(())
    })
}
#[test]
fn full_response_size_hints_are_reported_without_coercing_zero_or_rejecting()
-> Result<(), TestError> {
    with_plan(Profile::Edition2Draft, 1, &["x"], |plan| {
        let bytes = response(
            &[document("example.id", &[], &[("n", "x", b"\xf4")], None)?],
            "1.0",
        )?;
        let size = u64::try_from(bytes.as_bytes().len()).map_err(|_| TestError::Missing)?;
        let parsed =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        for (limit, expected) in [
            (None, Size::Unspecified),
            (Some(0), Size::ExceedsHint),
            (size.checked_sub(1), Size::ExceedsHint),
            (Some(size), Size::WithinHint),
            (Some(u64::MAX), Size::WithinHint),
        ] {
            let info = limit
                .map(|v| {
                    DocumentRequestInfo::new(
                        plan,
                        Id::new(0),
                        DocumentRequestOptions {
                            maximum_response_size: Some(v),
                            ..DocumentRequestOptions::default()
                        },
                    )
                })
                .transpose()?;
            let info = RequestInformation::new(plan, info.as_slice(), None)?;
            let request = encode_device_request_with_info::<4096>(&info)?;
            let matched = match_document_disclosures(&request, Id::new(0), &doc)?;
            let refs = [&matched];
            let coverage = evaluate_request_coverage(&request, &parsed, &refs, &[], SINGLE)?;
            assert_eq!(coverage.disposition(), State::Covered);
            assert_eq!(
                coverage
                    .documents()
                    .next()
                    .ok_or(TestError::Missing)?
                    .response_size_assessment(),
                expected
            );
        }
        Ok(())
    })
}
#[test]
fn issuer_filter_is_pending_and_unassigned_documents_prevent_complete_accounting()
-> Result<(), TestError> {
    with_plan(Profile::Edition2Draft, 1, &["x"], |plan| {
        let issuers = [RequestedIssuerIdentifier::new(b"synthetic")?];
        let metadata = [DocumentRequestInfo::new(
            plan,
            Id::new(0),
            DocumentRequestOptions {
                issuer_identifiers: Some(&issuers),
                ..DocumentRequestOptions::default()
            },
        )?];
        let info = RequestInformation::new(plan, &metadata, None)?;
        let request = encode_device_request_with_info::<4096>(&info)?;
        for count in [1usize, 2] {
            let documents = (0..count)
                .map(|_| document("example.id", &[], &[("n", "x", b"\xf4")], None))
                .collect::<Result<Vec<_>, _>>()?;
            let bytes = response(&documents, "1.0")?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let matched = match_document_disclosures(&request, Id::new(0), &doc)?;
            let refs = [&matched];
            let coverage = evaluate_request_coverage(&request, &parsed, &refs, &[], SINGLE)?;
            assert_eq!(
                coverage
                    .documents()
                    .next()
                    .ok_or(TestError::Missing)?
                    .disposition(),
                DocumentState::PendingIssuerFilter
            );
            assert_eq!(
                coverage.disposition(),
                if count == 1 {
                    State::PendingIssuerFilters
                } else {
                    State::MappingIncomplete
                }
            );
            assert_eq!(
                coverage.unassigned_document_count(),
                count.checked_sub(1).ok_or(TestError::Missing)?
            );
        }
        Ok(())
    })
}
#[test]
fn maximum_explicit_association_matrix_is_bounded_and_one_over_is_rejected() -> Result<(), TestError>
{
    with_plan(Profile::Iso2021, 16, &["x"], |plan| {
        let request = encode_device_request::<65536>(plan)?;
        let documents = (0..32)
            .map(|_| document("example.id", &[], &[("n", "x", b"\xf4")], None))
            .collect::<Result<Vec<_>, _>>()?;
        let bytes = response(&documents, "1.0")?;
        let parsed = UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), Encoding::Iso2021)?;
        let docs = parsed
            .documents()?
            .ok_or(TestError::Missing)?
            .collect::<Result<Vec<_>, _>>()?;
        let mut matches = Vec::new();
        for id in 0..16 {
            for doc in &docs {
                matches.push(match_document_disclosures(&request, Id::new(id), doc)?);
            }
        }
        let mut refs = matches.iter().collect::<Vec<_>>();
        let policy = Policy {
            unspecified_multiplicity: Multiplicity::MultipleDocuments,
            response_reuse: Reuse::Allow,
        };
        let coverage = evaluate_request_coverage(&request, &parsed, &refs, &[], policy)?;
        assert_eq!(coverage.disposition(), State::Covered);
        assert_eq!(coverage.associations().len(), 512);
        refs.push(matches.first().ok_or(TestError::Missing)?);
        failure(
            evaluate_request_coverage(&request, &parsed, &refs, &[], policy),
            Reason::ResourceLimit,
        );
        Ok(())
    })
}

#[test]
fn empty_batches_still_enforce_actual_request_major_and_current_support() -> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["x"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        for (version, reason) in [
            (
                "2.0",
                mdoc_core::ErrorReason::ResponseWire(
                    mdoc_core::ResponseWireErrorReason::RequestMajorExceeded,
                ),
            ),
            (
                "0.9",
                mdoc_core::ErrorReason::Version(mdoc_core::VersionErrorReason::UnsupportedMajor),
            ),
        ] {
            let bytes = response(&[], version)?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
            assert_eq!(
                evaluate_request_coverage(&request, &parsed, &[], &[], SINGLE)
                    .err()
                    .map(VerificationError::reason),
                Some(VerificationErrorReason::Reader(reason.into()))
            );
        }
        Ok(())
    })
}
