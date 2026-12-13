// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Alternatives require a complete single set and preserve each source intention.
#[path = "support/create_disclosure_match.rs"]
mod support;
use mdoc_core::{
    DocumentElementAlternatives, DocumentRequestId as Id, DocumentRequestInfo,
    DocumentRequestOptions, ElementAlternativeRule, ElementAlternativeSet,
    ElementDisclosureDisposition as Disposition, ElementIdentifier, ElementReference,
    IsoEncodingProfile as Encoding, Namespace, RequestInformation, RequestPlanProfile as Profile,
    UnverifiedDeviceResponse, encode_device_request_with_info, match_document_disclosures,
};
use support::{TestError, document, response, with_plan};
type ReturnedField<'a> = (&'a str, &'a str, &'a [u8]);
#[test]
fn first_complete_set_wins_and_shared_targets_keep_source_retention_separate()
-> Result<(), TestError> {
    with_plan(Profile::Edition2Draft, 1, &["x", "y"], |plan| {
        let ns = Namespace::new("n")?;
        let x = ElementIdentifier::new("x")?;
        let y = ElementIdentifier::new("y")?;
        let a = ElementIdentifier::new("a")?;
        let b = ElementIdentifier::new("b")?;
        let c = ElementIdentifier::new("c")?;
        let sx = ElementReference::new(&ns, &x);
        let sy = ElementReference::new(&ns, &y);
        let ab = [
            ElementReference::new(&ns, &a),
            ElementReference::new(&ns, &b),
        ];
        let c = [ElementReference::new(&ns, &c)];
        let first = [
            ElementAlternativeSet::new(&ab)?,
            ElementAlternativeSet::new(&c)?,
        ];
        let second = [ElementAlternativeSet::new(&c)?];
        let rules = [
            ElementAlternativeRule::new(plan.document(Id::new(0))?, &sx, &first)?,
            ElementAlternativeRule::new(plan.document(Id::new(0))?, &sy, &second)?,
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
        let scenarios: [(&[ReturnedField<'_>], Disposition, usize); 4] = [
            (
                &[("n", "a", b"\xf6"), ("n", "c", b"\xf4")],
                Disposition::Alternative { set_index: 1 },
                1,
            ),
            (
                &[
                    ("n", "a", b"\xf6"),
                    ("n", "b", b"\xf4"),
                    ("n", "c", b"\xf5"),
                ],
                Disposition::Alternative { set_index: 0 },
                0,
            ),
            (
                &[
                    ("n", "x", b"\xf4"),
                    ("n", "a", b"\xf6"),
                    ("n", "b", b"\xf4"),
                    ("n", "c", b"\xf5"),
                ],
                Disposition::Direct(mdoc_core::DisclosureOrigin::Device),
                2,
            ),
            (&[("n", "a", b"\xf6")], Disposition::Uncovered, 1),
        ];
        for (returned, expected, unused) in scenarios {
            let bytes = response(&[document("example.id", &[], returned, None)?], "1.1")?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let result = match_document_disclosures(&request, Id::new(0), &doc)?;
            assert_eq!(
                result
                    .elements()
                    .next()
                    .ok_or(TestError::Missing)?
                    .disposition(),
                expected
            );
            assert_eq!(result.unused_disclosure_count(), unused);
            let retention = result
                .elements()
                .map(|v| v.selected_element().retention().intends_to_retain())
                .collect::<Vec<_>>();
            assert_eq!(retention, [false, true]);
            if expected != Disposition::Uncovered {
                assert_eq!(result.uncovered_element_count(), 0);
                assert_eq!(
                    result
                        .elements()
                        .nth(1)
                        .ok_or(TestError::Missing)?
                        .disposition(),
                    Disposition::Alternative { set_index: 0 }
                );
            } else {
                assert_eq!(result.uncovered_element_count(), 2);
            }
        }
        Ok(())
    })
}
#[test]
fn partial_sets_wrong_namespaces_and_different_documents_cannot_be_combined()
-> Result<(), TestError> {
    with_plan(Profile::Edition2Draft, 1, &["x"], |plan| {
        let ns = Namespace::new("n")?;
        let x = ElementIdentifier::new("x")?;
        let a = ElementIdentifier::new("a")?;
        let b = ElementIdentifier::new("b")?;
        let source = ElementReference::new(&ns, &x);
        let targets = [
            ElementReference::new(&ns, &a),
            ElementReference::new(&ns, &b),
        ];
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
        let documents = [
            document(
                "example.id",
                &[("n", "a", b"\xf5")],
                &[("N", "b", b"\xf5")],
                None,
            )?,
            document("example.id", &[], &[("n", "b", b"\xf5")], None)?,
        ];
        let bytes = response(&documents, "1.0")?;
        let parsed =
            UnverifiedDeviceResponse::parse::<8192>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        for position in [0, 1] {
            let doc = parsed.document_at(position)?.ok_or(TestError::Missing)?;
            let result = match_document_disclosures(&request, Id::new(0), &doc)?;
            assert_eq!(result.uncovered_element_count(), 1);
            assert_eq!(
                result.unused_disclosure_count(),
                if position == 0 { 2 } else { 1 }
            );
        }
        Ok(())
    })
}
#[test]
fn original_wide_value_headers_are_borrowed_for_2021() -> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["x"], |plan| {
        let request = mdoc_core::encode_device_request::<4096>(plan)?;
        let wide = b"\xd9\x00\x18\x41\x00";
        let bytes = response(
            &[document("example.id", &[("n", "x", wide)], &[], None)?],
            "1.0",
        )?;
        let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let result = match_document_disclosures(&request, Id::new(0), &doc)?;
        assert_eq!(
            result
                .disclosures()
                .next()
                .ok_or(TestError::Missing)?
                .value_cbor(),
            wide
        );
        assert_eq!(result.uncovered_element_count(), 0);
        Ok(())
    })
}
#[test]
fn maximum_inventory_and_selected_count_fit_but_extra_matching_work_is_bounded()
-> Result<(), TestError> {
    use mdoc_core::{
        DeviceRequestPlan, DisclosureMatchErrorReason, DisclosureRequest, DocumentType,
        ErrorReason, ReaderError, RequestedElement, RequestedNamespace, RetentionIntent,
    };
    let names = (0..256).map(|v| format!("e{v:03}")).collect::<Vec<_>>();
    let issuer_ns = (0..4).map(|v| format!("i{v}")).collect::<Vec<_>>();
    let device_ns = (0..4).map(|v| format!("d{v}")).collect::<Vec<_>>();
    let issuer = names
        .iter()
        .enumerate()
        .map(|(i, n)| (issuer_ns[i / 64].as_str(), n.as_str(), b"\xf4".as_slice()))
        .collect::<Vec<_>>();
    let device = names
        .iter()
        .enumerate()
        .map(|(i, n)| (device_ns[i / 64].as_str(), n.as_str(), b"\xf6".as_slice()))
        .collect::<Vec<_>>();
    let bytes = response(&[document("example.id", &issuer, &device, None)?], "1.0")?;
    let parsed =
        UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), Encoding::Edition2Draft)?;
    let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
    let request_ns = (0..4)
        .map(|v| Namespace::new(&format!("r{v}")))
        .collect::<Result<Vec<_>, _>>()?;
    let ids = names
        .iter()
        .map(|v| ElementIdentifier::new(v))
        .collect::<Result<Vec<_>, _>>()?;
    let elements = ids
        .iter()
        .map(|v| RequestedElement::new(v, RetentionIntent::TransactionOnly))
        .collect::<Vec<_>>();
    let groups = request_ns
        .iter()
        .zip(elements.chunks(64))
        .map(|(ns, items)| RequestedNamespace::new(ns, items))
        .collect::<Result<Vec<_>, _>>()?;
    let kind = DocumentType::new("example.id")?;
    let documents = [DisclosureRequest::new(&kind, &groups)?];
    let plan = DeviceRequestPlan::new(Profile::Edition2Draft, &documents, None)?;
    let request = mdoc_core::encode_device_request::<65536>(&plan)?;
    let result = match_document_disclosures(&request, Id::new(0), &doc)?;
    assert_eq!(result.uncovered_element_count(), 256);
    assert_eq!(result.disclosures().count(), 512);
    assert_eq!(result.unused_disclosure_count(), 512);
    let source = ElementReference::new(&request_ns[0], &ids[0]);
    let missing = ElementIdentifier::new("absent")?;
    let targets = [ElementReference::new(&request_ns[0], &missing)];
    let sets = [ElementAlternativeSet::new(&targets)?];
    let rules = [ElementAlternativeRule::new(
        plan.document(Id::new(0))?,
        &source,
        &sets,
    )?];
    let alternatives = DocumentElementAlternatives::new(&plan, Id::new(0), &rules)?;
    let metadata = [DocumentRequestInfo::new(
        &plan,
        Id::new(0),
        DocumentRequestOptions {
            alternatives: Some(&alternatives),
            ..DocumentRequestOptions::default()
        },
    )?];
    let info = RequestInformation::new(&plan, &metadata, None)?;
    let request = encode_device_request_with_info::<65536>(&info)?;
    assert_eq!(
        match_document_disclosures(&request, Id::new(0), &doc)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::DisclosureMatch(
            DisclosureMatchErrorReason::ResourceLimit
        ))
    );
    Ok(())
}

#[test]
fn complete_sets_may_mix_origins_but_never_recursively_expand_other_rules() -> Result<(), TestError>
{
    with_plan(Profile::Edition2Draft, 1, &["x", "y"], |plan| {
        let ns = Namespace::new("n")?;
        let x = ElementIdentifier::new("x")?;
        let y = ElementIdentifier::new("y")?;
        let a = ElementIdentifier::new("a")?;
        let b = ElementIdentifier::new("b")?;
        let sx = ElementReference::new(&ns, &x);
        let sy = ElementReference::new(&ns, &y);
        let y_ref = [ElementReference::new(&ns, &y)];
        let ab = [
            ElementReference::new(&ns, &a),
            ElementReference::new(&ns, &b),
        ];
        let xs = [ElementAlternativeSet::new(&y_ref)?];
        let ys = [ElementAlternativeSet::new(&ab)?];
        let rules = [
            ElementAlternativeRule::new(plan.document(Id::new(0))?, &sx, &xs)?,
            ElementAlternativeRule::new(plan.document(Id::new(0))?, &sy, &ys)?,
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
            &[document(
                "example.id",
                &[("n", "a", b"\xf4")],
                &[("n", "b", b"\xf6")],
                None,
            )?],
            "1.0",
        )?;
        let parsed =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let result = match_document_disclosures(&request, Id::new(0), &doc)?;
        assert_eq!(
            result
                .elements()
                .map(|v| v.disposition())
                .collect::<Vec<_>>(),
            [
                Disposition::Uncovered,
                Disposition::Alternative { set_index: 0 }
            ]
        );
        assert_eq!(result.uncovered_element_count(), 1);
        assert_eq!(result.unused_disclosure_count(), 0);
        Ok(())
    })
}
