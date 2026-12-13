// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Safe original-target inference, nearest disclosed witnesses and protected owners.
#[path = "support/create_age_match.rs"]
mod support;
use mdoc_core::{
    DisclosureOrigin, DocumentRequestId as Id, IsoEncodingProfile as Encoding,
    RequestPlanProfile as Profile, UnverifiedDeviceResponse, encode_device_request,
    match_document_disclosures,
};
use mdoc_mdl::{
    AgeBindingErrorReason as BindingReason, AgeConclusion as Conclusion, ISO_MDL_NAMESPACE as NS,
    MDL_DOCUMENT_TYPE as DOC, MdlAgeTargetRoute as Route, MdlDocument, MdlError,
    MdlErrorReason as Reason, UnverifiedMdlAgeMatch, match_mdl_age_disclosures,
};
use support::{TestError, document, response, with_plan};
static_assertions::assert_impl_all!(UnverifiedMdlAgeMatch<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(UnverifiedMdlAgeMatch<'static>:Clone,Copy,core::fmt::Display);
static_assertions::assert_impl_all!(mdoc_mdl::MdlAgeBinding<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(mdoc_mdl::MdlAgeBinding<'static>:Clone,Copy,core::fmt::Display);
fn failure<T>(value: Result<T, MdlError>, reason: Reason) {
    assert_eq!(value.err().map(MdlError::reason), Some(reason));
}
#[test]
fn every_single_attestation_and_query_has_safe_direction_and_exact_witness() -> Result<(), TestError>
{
    for threshold in 0..100u8 {
        let name = format!("age_over_{threshold:02}");
        for answer in [false, true] {
            let value = if answer {
                b"\xf5".as_slice()
            } else {
                b"\xf4".as_slice()
            };
            let bytes = response(&[document(DOC, &[(NS, &name, value)], &[], None)?], "1.0")?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&doc)?;
            for query in 0..100u8 {
                let requested = format!("age_over_{query:02}");
                with_plan(Profile::Iso2021, 1, &[&requested], |plan| {
                    let request = encode_device_request::<4096>(plan)?;
                    let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
                    let ages = match_mdl_age_disclosures(&generic, &mdl)?;
                    let binding = ages.requested_age(0, 0)?;
                    let expected = if answer && threshold >= query {
                        Conclusion::AtLeastRequested
                    } else if !answer && threshold <= query {
                        Conclusion::BelowRequested
                    } else {
                        Conclusion::Undetermined
                    };
                    assert_eq!(binding.conclusion()?, expected);
                    assert_eq!(binding.target_identifier().as_str(), requested);
                    assert_eq!(
                        binding.route(),
                        Route::Requested {
                            namespace_index: 0,
                            element_index: 0
                        }
                    );
                    assert!(core::ptr::eq(ages.disclosure_match(), &generic));
                    assert!(core::ptr::eq(ages.mdl_document(), &mdl));
                    assert!(core::ptr::eq(binding.owner(), &ages));
                    assert_eq!(ages.returned_attestation_count(), 1);
                    assert!(!ages.returned_recommendation_exceeded());
                    if let Some(witness) = binding.witness()? {
                        assert_ne!(expected, Conclusion::Undetermined);
                        assert_eq!(witness.identifier(), name);
                        assert_eq!(witness.namespace(), NS);
                        assert_eq!(witness.origin(), DisclosureOrigin::Issuer);
                        assert_eq!(witness.value_cbor(), value);
                        let source = generic.disclosures().next().ok_or(TestError::Missing)?;
                        assert!(core::ptr::eq(
                            witness.value_cbor().as_ptr(),
                            source.value_cbor().as_ptr()
                        ));
                    } else {
                        assert_eq!(expected, Conclusion::Undetermined);
                    }
                    Ok(())
                })?;
            }
        }
    }
    Ok(())
}
#[test]
fn nearest_disclosed_true_and_false_are_selected_without_conflating_negative_answers()
-> Result<(), TestError> {
    with_plan(Profile::Edition2Draft, 1, &["age_over_18"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        for (returned, expected, name) in [
            (
                vec![
                    (NS, "age_over_30", b"\xf5".as_slice()),
                    (NS, "age_over_21", b"\xf5".as_slice()),
                ],
                Conclusion::AtLeastRequested,
                "age_over_21",
            ),
            (
                vec![
                    (NS, "age_over_12", b"\xf4".as_slice()),
                    (NS, "age_over_16", b"\xf4".as_slice()),
                ],
                Conclusion::BelowRequested,
                "age_over_16",
            ),
        ] {
            let bytes = response(&[document(DOC, &returned, &[], None)?], "1.99")?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&doc)?;
            let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
            assert_eq!(generic.uncovered_element_count(), 1);
            let ages = match_mdl_age_disclosures(&generic, &mdl)?;
            let binding = ages.requested_age(0, 0)?;
            assert_eq!(binding.conclusion()?, expected);
            assert_eq!(
                binding.witness()?.ok_or(TestError::Missing)?.identifier(),
                name
            );
            assert_eq!(generic.uncovered_element_count(), 1);
            assert_eq!(format!("{ages:?}"), "UnverifiedMdlAgeMatch(REDACTED)");
            assert_eq!(format!("{binding:?}"), "MdlAgeBinding(REDACTED)");
        }
        Ok(())
    })
}
#[test]
fn missing_and_insufficient_claims_are_undetermined_and_reports_do_not_supply_values()
-> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["age_over_18"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        for values in [
            vec![],
            vec![(NS, "age_over_16", b"\xf5".as_slice())],
            vec![(NS, "age_over_21", b"\xf4".as_slice())],
            vec![("org.example", "age_over_21", b"\xf5".as_slice())],
        ] {
            let bytes = response(
                &[document(DOC, &values, &[], Some((NS, "age_over_18")))?],
                "1.0",
            )?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&doc)?;
            let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
            let ages = match_mdl_age_disclosures(&generic, &mdl)?;
            let binding = ages.requested_age(0, 0)?;
            assert_eq!(binding.conclusion()?, Conclusion::Undetermined);
            assert!(binding.witness()?.is_none());
        }
        Ok(())
    })
}
#[test]
fn contradictory_intervals_fail_before_any_witness_can_hide_the_problem() -> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["age_over_18"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let bytes = response(
            &[document(
                DOC,
                &[(NS, "age_over_21", b"\xf5"), (NS, "age_over_18", b"\xf4")],
                &[],
                None,
            )?],
            "1.0",
        )?;
        let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let mdl = MdlDocument::parse(&doc)?;
        let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
        failure(
            match_mdl_age_disclosures(&generic, &mdl),
            Reason::ContradictoryAge,
        );
        Ok(())
    })
}
#[test]
fn source_profiles_context_and_original_indices_are_enforced() -> Result<(), TestError> {
    with_plan(
        Profile::Edition2Draft,
        1,
        &["age_over_18", "height"],
        |plan| {
            let request = encode_device_request::<4096>(plan)?;
            let bytes = response(
                &[document(DOC, &[], &[(NS, "age_over_21", b"\xf5")], None)?],
                "1.0",
            )?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let alias = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&doc)?;
            let other = MdlDocument::parse(&alias)?;
            let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
            failure(
                match_mdl_age_disclosures(&generic, &other),
                Reason::AgeBinding(BindingReason::ContextMismatch),
            );
            let ages = match_mdl_age_disclosures(&generic, &mdl)?;
            assert_eq!(
                ages.requested_age(0, 0)?
                    .witness()?
                    .ok_or(TestError::Missing)?
                    .origin(),
                DisclosureOrigin::Device
            );
            failure(
                ages.requested_age(usize::MAX, 0),
                Reason::AgeBinding(BindingReason::NamespaceIndex),
            );
            failure(
                ages.requested_age(0, usize::MAX),
                Reason::AgeBinding(BindingReason::ElementIndex),
            );
            failure(
                ages.requested_age(0, 1),
                Reason::AgeBinding(BindingReason::NotAgeTarget),
            );
            failure(
                ages.alternative_age(0, 0, 0),
                Reason::AgeBinding(BindingReason::AlternativesAbsent),
            );
            let old = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
            let old_doc = old.document_at(0)?.ok_or(TestError::Missing)?;
            failure(MdlDocument::parse(&old_doc), Reason::DisallowedSignedSource);
            Ok(())
        },
    )
}
#[test]
fn no_age_target_and_excess_direct_queries_have_precise_reasons() -> Result<(), TestError> {
    for (names, reason) in [
        (
            vec!["height"],
            Reason::AgeBinding(BindingReason::NoAgeTargets),
        ),
        (
            vec!["age_over_16", "age_over_18", "age_over_21"],
            Reason::TooManyAgeRequests,
        ),
        (vec!["age_over_100"], Reason::InvalidAgeThreshold),
    ] {
        with_plan(Profile::Iso2021, 1, &names, |plan| {
            let request = encode_device_request::<4096>(plan)?;
            let bytes = response(&[document(DOC, &[], &[], None)?], "1.0")?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&doc)?;
            let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
            failure(match_mdl_age_disclosures(&generic, &mdl), reason);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn same_response_resolves_the_actual_indexed_request_instead_of_reusing_another_query()
-> Result<(), TestError> {
    use mdoc_core::{
        DeviceRequestPlan, DisclosureRequest, DocumentType, ElementIdentifier, Namespace,
        RequestedElement, RequestedNamespace, RetentionIntent,
    };
    let kind = DocumentType::new(DOC)?;
    let ns = Namespace::new(NS)?;
    let a = ElementIdentifier::new("age_over_16")?;
    let b = ElementIdentifier::new("age_over_21")?;
    let first = [RequestedElement::new(&a, RetentionIntent::TransactionOnly)];
    let second = [RequestedElement::new(&b, RetentionIntent::IntendToRetain)];
    let aa = [RequestedNamespace::new(&ns, &first)?];
    let bb = [RequestedNamespace::new(&ns, &second)?];
    let docs = [
        DisclosureRequest::new(&kind, &aa)?,
        DisclosureRequest::new(&kind, &bb)?,
    ];
    let plan = DeviceRequestPlan::new(Profile::Iso2021, &docs, None)?;
    let request = encode_device_request::<4096>(&plan)?;
    let bytes = response(
        &[document(DOC, &[(NS, "age_over_18", b"\xf5")], &[], None)?],
        "1.0",
    )?;
    let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
    let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    for (id, expected, retention) in [
        (0, Conclusion::AtLeastRequested, false),
        (1, Conclusion::Undetermined, true),
    ] {
        let generic = match_document_disclosures(&request, Id::new(id), &doc)?;
        let ages = match_mdl_age_disclosures(&generic, &mdl)?;
        let binding = ages.requested_age(0, 0)?;
        assert_eq!(binding.conclusion()?, expected);
        assert_eq!(
            binding.source_selection().retention().intends_to_retain(),
            retention
        );
    }
    Ok(())
}
