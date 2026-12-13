// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Declared age alternatives preserve their source and never complete unrelated fields.
#[path = "support/create_age_match.rs"]
mod support;
use mdoc_core::{
    DocumentElementAlternatives, DocumentRequestId as Id, DocumentRequestInfo,
    DocumentRequestOptions, ElementAlternativeRule, ElementAlternativeSet, ElementIdentifier,
    ElementReference, IsoEncodingProfile as Encoding, Namespace, RequestInformation,
    RequestPlanProfile as Profile, UnverifiedDeviceResponse, encode_device_request,
    encode_device_request_with_info, match_document_disclosures,
};
use mdoc_mdl::{
    AgeBindingErrorReason as BindingReason, AgeConclusion as Conclusion, ISO_MDL_NAMESPACE as NS,
    MDL_DOCUMENT_TYPE as DOC, MdlAgeTargetRoute as Route, MdlDocument, MdlError,
    MdlErrorReason as Reason, match_mdl_age_disclosures,
};
use support::{TestError, document, response, with_plan};
fn failure<T>(result: Result<T, MdlError>, reason: BindingReason) {
    assert_eq!(
        result.err().map(MdlError::reason),
        Some(Reason::AgeBinding(reason))
    );
}
#[test]
fn shared_alternative_witnesses_preserve_each_original_source_intention() -> Result<(), TestError> {
    with_plan(Profile::Edition2Draft, 1, &["height", "weight"], |plan| {
        let ns = Namespace::new(NS)?;
        let height = ElementIdentifier::new("height")?;
        let weight = ElementIdentifier::new("weight")?;
        let age = ElementIdentifier::new("age_over_18")?;
        let name = ElementIdentifier::new("given_name")?;
        let height_ref = ElementReference::new(&ns, &height);
        let weight_ref = ElementReference::new(&ns, &weight);
        let targets = [
            ElementReference::new(&ns, &age),
            ElementReference::new(&ns, &name),
        ];
        let sets = [ElementAlternativeSet::new(&targets)?];
        let rules = [
            ElementAlternativeRule::new(plan.document(Id::new(0))?, &height_ref, &sets)?,
            ElementAlternativeRule::new(plan.document(Id::new(0))?, &weight_ref, &sets)?,
        ];
        let alternatives = DocumentElementAlternatives::new(plan, Id::new(0), &rules)?;
        let metadata = [DocumentRequestInfo::new(
            plan,
            Id::new(0),
            DocumentRequestOptions {
                alternatives: Some(&alternatives),
                ..DocumentRequestOptions::default()
            },
        )?];
        let info = RequestInformation::new(plan, &metadata, None)?;
        let request = encode_device_request_with_info::<4096>(&info)?;
        let bytes = response(
            &[document(DOC, &[(NS, "age_over_21", b"\xf5")], &[], None)?],
            "1.0",
        )?;
        let parsed =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let mdl = MdlDocument::parse(&doc)?;
        let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
        let ages = match_mdl_age_disclosures(&generic, &mdl)?;
        let first = ages.alternative_age(0, 0, 0)?;
        let second = ages.alternative_age(1, 0, 0)?;
        assert_eq!(first.conclusion()?, Conclusion::AtLeastRequested);
        assert_eq!(second.conclusion()?, Conclusion::AtLeastRequested);
        assert!(!first.source_selection().retention().intends_to_retain());
        assert!(second.source_selection().retention().intends_to_retain());
        assert!(core::ptr::eq(
            first.source_selection(),
            rules[0].selection()
        ));
        assert!(core::ptr::eq(
            second.source_selection(),
            rules[1].selection()
        ));
        assert!(core::ptr::eq(first.target_identifier(), &age));
        assert!(core::ptr::eq(first.target_namespace(), &ns));
        assert_eq!(
            second.route(),
            Route::Alternative {
                rule_index: 1,
                set_index: 0,
                member_index: 0
            }
        );
        assert_eq!(generic.uncovered_element_count(), 2);
        failure(
            ages.alternative_age(usize::MAX, 0, 0),
            BindingReason::RuleIndex,
        );
        failure(
            ages.alternative_age(0, usize::MAX, 0),
            BindingReason::SetIndex,
        );
        failure(
            ages.alternative_age(0, 0, usize::MAX),
            BindingReason::MemberIndex,
        );
        failure(ages.alternative_age(0, 0, 1), BindingReason::NotAgeTarget);
        Ok(())
    })
}
#[test]
fn foreign_namespace_age_spelling_is_not_an_iso_target() -> Result<(), TestError> {
    with_plan(
        Profile::Edition2Draft,
        1,
        &["age_over_18", "height"],
        |plan| {
            let ns = Namespace::new(NS)?;
            let foreign = Namespace::new("org.example")?;
            let height = ElementIdentifier::new("height")?;
            let age = ElementIdentifier::new("age_over_18")?;
            let source = ElementReference::new(&ns, &height);
            let targets = [ElementReference::new(&foreign, &age)];
            let sets = [ElementAlternativeSet::new(&targets)?];
            let rules = [ElementAlternativeRule::new(
                plan.document(Id::new(0))?,
                &source,
                &sets,
            )?];
            let alternatives = DocumentElementAlternatives::new(plan, Id::new(0), &rules)?;
            let metadata = [DocumentRequestInfo::new(
                plan,
                Id::new(0),
                DocumentRequestOptions {
                    alternatives: Some(&alternatives),
                    ..DocumentRequestOptions::default()
                },
            )?];
            let info = RequestInformation::new(plan, &metadata, None)?;
            let request = encode_device_request_with_info::<4096>(&info)?;
            let bytes = response(
                &[document(
                    DOC,
                    &[("org.example", "age_over_21", b"\xf5")],
                    &[],
                    None,
                )?],
                "1.0",
            )?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&doc)?;
            let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
            let ages = match_mdl_age_disclosures(&generic, &mdl)?;
            assert_eq!(ages.returned_attestation_count(), 0);
            assert_eq!(
                ages.requested_age(0, 0)?.conclusion()?,
                Conclusion::Undetermined
            );
            failure(ages.alternative_age(0, 0, 0), BindingReason::NotAgeTarget);
            Ok(())
        },
    )
}
#[test]
fn full_two_digit_inventory_is_bounded_and_return_recommendation_is_not_a_must()
-> Result<(), TestError> {
    with_plan(
        Profile::Edition2Draft,
        1,
        &["age_over_18", "age_over_99"],
        |plan| {
            let names = (0..100)
                .map(|i| format!("age_over_{i:02}"))
                .collect::<Vec<_>>();
            let issuer = names[..64]
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    (
                        NS,
                        n.as_str(),
                        if i < 50 {
                            b"\xf5".as_slice()
                        } else {
                            b"\xf4".as_slice()
                        },
                    )
                })
                .collect::<Vec<_>>();
            let device = names[64..]
                .iter()
                .map(|n| (NS, n.as_str(), b"\xf4".as_slice()))
                .collect::<Vec<_>>();
            let bytes = response(&[document(DOC, &issuer, &device, None)?], "1.0")?;
            let parsed = UnverifiedDeviceResponse::parse::<65536>(
                bytes.as_bytes(),
                Encoding::Edition2Draft,
            )?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let mdl = MdlDocument::parse(&doc)?;
            let request = encode_device_request::<4096>(plan)?;
            let generic = match_document_disclosures(&request, Id::new(0), &doc)?;
            let ages = match_mdl_age_disclosures(&generic, &mdl)?;
            assert_eq!(ages.returned_attestation_count(), 100);
            assert!(ages.returned_recommendation_exceeded());
            assert_eq!(
                ages.requested_age(0, 0)?.conclusion()?,
                Conclusion::AtLeastRequested
            );
            assert_eq!(
                ages.requested_age(0, 1)?.conclusion()?,
                Conclusion::BelowRequested
            );
            assert_eq!(
                ages.requested_age(0, 1)?
                    .witness()?
                    .ok_or(TestError::Missing)?
                    .origin(),
                mdoc_core::DisclosureOrigin::Device
            );
            Ok(())
        },
    )
}
#[test]
fn malformed_values_and_duplicate_sources_fail_in_existing_mdl_and_wire_models()
-> Result<(), TestError> {
    for value in [b"\x00".as_slice(), b"\xf6", b"\x64true"] {
        let bytes = response(
            &[document(DOC, &[(NS, "age_over_18", value)], &[], None)?],
            "1.0",
        )?;
        let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        assert_eq!(
            MdlDocument::parse(&doc).err().map(MdlError::reason),
            Some(Reason::IncorrectType)
        );
    }
    let bytes = response(
        &[document(
            DOC,
            &[(NS, "age_over_18", b"\xf5")],
            &[(NS, "age_over_18", b"\xf4")],
            None,
        )?],
        "1.0",
    )?;
    assert_eq!(
        UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)
            .err()
            .map(mdoc_core::ReaderError::reason),
        Some(mdoc_core::ErrorReason::ResponseWire(
            mdoc_core::ResponseWireErrorReason::DuplicateSignedElement
        ))
    );
    Ok(())
}
