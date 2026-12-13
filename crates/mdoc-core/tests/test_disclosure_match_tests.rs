// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Qualified coverage, exact values, explicit index and unverified-policy boundaries.
#[path = "support/create_disclosure_match.rs"]
mod support;
use mdoc_core::{
    DeviceRequestPlan, DisclosureMatchErrorReason as Reason, DisclosureOrigin as Origin,
    DisclosureRequest, DocumentRequestId as Id, DocumentRequestInfo, DocumentRequestOptions,
    DocumentType, ElementDisclosureDisposition as Disposition, ElementIdentifier, ErrorReason,
    IsoEncodingProfile as Encoding, Namespace, ReaderError, RequestInformation,
    RequestPlanErrorReason, RequestPlanProfile as Profile, RequestedElement,
    RequestedIssuerIdentifier, RequestedNamespace, ResponseWireErrorReason, RetentionIntent,
    UnverifiedDeviceResponse, UnverifiedDisclosureMatch, VersionErrorReason, encode_device_request,
    encode_device_request_with_info, match_document_disclosures,
};
use support::{TestError, document, response, with_plan};
static_assertions::assert_impl_all!(UnverifiedDisclosureMatch<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(UnverifiedDisclosureMatch<'static>:Clone,Copy,core::fmt::Display);
static_assertions::assert_not_impl_any!(mdoc_core::ReturnedDisclosure<'static>:Clone,Copy,core::fmt::Display);
const FIXED: &[u8] = include_bytes!("../../../vectors/disclosures/direct-false.cbor");
fn failure<T>(value: Result<T, ReaderError>, reason: Reason) {
    assert_eq!(
        value.err().map(ReaderError::reason),
        Some(ErrorReason::DisclosureMatch(reason))
    );
}
#[test]
fn fixed_false_value_and_exact_original_owner_association() -> Result<(), TestError> {
    let doc = document("example.id", &[], &[("n", "x", b"\xf4")], None)?;
    assert_eq!(response(&[doc], "1.0")?.as_bytes(), FIXED);
    for (profile, encoding) in [
        (Profile::Iso2021, Encoding::Iso2021),
        (Profile::Edition2Draft, Encoding::Edition2Draft),
    ] {
        with_plan(profile, 2, &["x"], |plan| {
            let request = encode_device_request::<4096>(plan)?;
            let parsed = UnverifiedDeviceResponse::parse::<4096>(FIXED, encoding)?;
            let document = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            let matched = match_document_disclosures(&request, Id::new(1), &document)?;
            assert!(core::ptr::eq(matched.request(), &request));
            assert!(core::ptr::eq(matched.document(), &document));
            assert_eq!(matched.request_id().value(), 1);
            assert_eq!(matched.document().position(), 0);
            assert_eq!(matched.uncovered_element_count(), 0);
            assert_eq!(matched.unused_disclosure_count(), 0);
            assert!(!matched.issuer_filter_required());
            let result = matched.elements().next().ok_or(TestError::Missing)?;
            assert!(core::ptr::eq(result.owner(), &matched));
            assert!(core::ptr::eq(
                result.selected_element(),
                &plan.documents()[1].namespaces()[0].elements()[0]
            ));
            assert_eq!(result.disposition(), Disposition::Direct(Origin::Device));
            let value = matched.disclosures().next().ok_or(TestError::Missing)?;
            assert!(core::ptr::eq(value.owner(), &matched));
            assert_eq!(value.namespace(), "n");
            assert_eq!(value.identifier(), "x");
            assert_eq!(value.value_cbor(), b"\xf4");
            assert!(value.used());
            assert_eq!(value.origin(), Origin::Device);
            let original = document
                .device_signed()
                .namespaces()
                .find_namespace(&Namespace::new("n")?)?
                .ok_or(TestError::Missing)?
                .find_element(&ElementIdentifier::new("x")?)?
                .ok_or(TestError::Missing)?;
            assert!(core::ptr::eq(
                value.value_cbor().as_ptr(),
                original.value_cbor().as_ptr()
            ));
            Ok(())
        })?;
    }
    Ok(())
}
#[test]
fn null_false_and_reported_missing_are_distinct_with_namespace_case_and_unicode()
-> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["x", "y", "é"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let doc = document(
            "example.id",
            &[("n", "x", b"\xf6")],
            &[("N", "y", b"\xf5"), ("n", "e\u{301}", b"\xf4")],
            Some(("n", "y")),
        )?;
        let bytes = response(&[doc], "1.999999999")?;
        let parsed = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let result = match_document_disclosures(&request, Id::new(0), &doc)?;
        assert_eq!(result.uncovered_element_count(), 2);
        assert_eq!(result.unused_disclosure_count(), 2);
        assert_eq!(
            result
                .elements()
                .map(|v| v.disposition())
                .collect::<Vec<_>>(),
            [
                Disposition::Direct(Origin::Issuer),
                Disposition::Uncovered,
                Disposition::Uncovered
            ]
        );
        assert_eq!(
            result
                .disclosures()
                .next()
                .ok_or(TestError::Missing)?
                .value_cbor(),
            b"\xf6"
        );
        assert_eq!(
            result
                .unused_disclosures()
                .map(|v| v.identifier().to_owned())
                .collect::<Vec<_>>(),
            ["y", "e\u{301}"]
        );
        Ok(())
    })
}
#[test]
fn matching_never_combines_fields_from_different_response_documents() -> Result<(), TestError> {
    with_plan(Profile::Edition2Draft, 1, &["x", "y"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let bytes = response(
            &[
                document("example.id", &[], &[("n", "x", b"\xf5")], None)?,
                document("example.id", &[], &[("n", "y", b"\xf4")], None)?,
            ],
            "1.1",
        )?;
        let parsed =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Edition2Draft)?;
        for position in [0, 1] {
            let doc = parsed.document_at(position)?.ok_or(TestError::Missing)?;
            let result = match_document_disclosures(&request, Id::new(0), &doc)?;
            assert_eq!(result.uncovered_element_count(), 1);
            assert_eq!(result.document().position(), position);
        }
        Ok(())
    })
}
#[test]
fn duplicate_issuer_device_identity_is_not_arbitrarily_selected_under_2021() -> Result<(), TestError>
{
    with_plan(Profile::Iso2021, 1, &["x"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        for value in [b"\xf4".as_slice(), b"\xf5"] {
            let bytes = response(
                &[document(
                    "example.id",
                    &[("n", "x", b"\xf4")],
                    &[("n", "x", value)],
                    None,
                )?],
                "1.0",
            )?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            failure(
                match_document_disclosures(&request, Id::new(0), &doc),
                Reason::AmbiguousReturnedElement,
            );
        }
        Ok(())
    })
}
#[test]
fn original_profile_type_index_and_major_are_enforced_before_coverage() -> Result<(), TestError> {
    with_plan(Profile::Iso2021, 1, &["x"], |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let parsed = UnverifiedDeviceResponse::parse::<4096>(FIXED, Encoding::Edition2Draft)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        failure(
            match_document_disclosures(&request, Id::new(0), &doc),
            Reason::ProfileMismatch,
        );
        assert_eq!(
            match_document_disclosures(&request, Id::new(u64::MAX), &doc)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::RequestPlan(
                RequestPlanErrorReason::DocumentReferenceOutOfRange
            ))
        );
        for (kind, version, reason) in [
            (
                "other",
                "1.0",
                ErrorReason::DisclosureMatch(Reason::DocumentTypeMismatch),
            ),
            (
                "example.id",
                "2.0",
                ErrorReason::ResponseWire(ResponseWireErrorReason::RequestMajorExceeded),
            ),
            (
                "example.id",
                "0.9",
                ErrorReason::Version(VersionErrorReason::UnsupportedMajor),
            ),
        ] {
            let bytes = response(&[document(kind, &[], &[], None)?], version)?;
            let parsed =
                UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Encoding::Iso2021)?;
            let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
            assert_eq!(
                match_document_disclosures(&request, Id::new(0), &doc)
                    .err()
                    .map(ReaderError::reason),
                Some(reason)
            );
        }
        Ok(())
    })
}
#[test]
fn issuer_filter_presence_remains_an_explicit_unchecked_obligation() -> Result<(), TestError> {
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
        let parsed = UnverifiedDeviceResponse::parse::<4096>(FIXED, Encoding::Edition2Draft)?;
        let doc = parsed.document_at(0)?.ok_or(TestError::Missing)?;
        let result = match_document_disclosures(&request, Id::new(0), &doc)?;
        assert_eq!(result.uncovered_element_count(), 0);
        assert!(result.issuer_filter_required());
        assert!(core::ptr::eq(
            result.request().information().ok_or(TestError::Missing)?,
            &info
        ));
        assert_eq!(format!("{result:?}"), "UnverifiedDisclosureMatch(REDACTED)");
        assert_eq!(
            format!("{:?}", result.elements().next().ok_or(TestError::Missing)?),
            "ElementDisclosureMatch(REDACTED)"
        );
        assert_eq!(
            format!(
                "{:?}",
                result.disclosures().next().ok_or(TestError::Missing)?
            ),
            "ReturnedDisclosure(REDACTED)"
        );
        Ok(())
    })
}
#[test]
fn equal_document_types_keep_distinct_request_selection_semantics() -> Result<(), TestError> {
    let kind = DocumentType::new("example.id")?;
    let ns = Namespace::new("n")?;
    let x = ElementIdentifier::new("x")?;
    let y = ElementIdentifier::new("y")?;
    let first = [RequestedElement::new(&x, RetentionIntent::TransactionOnly)];
    let second = [RequestedElement::new(&y, RetentionIntent::IntendToRetain)];
    let a = [RequestedNamespace::new(&ns, &first)?];
    let b = [RequestedNamespace::new(&ns, &second)?];
    let docs = [
        DisclosureRequest::new(&kind, &a)?,
        DisclosureRequest::new(&kind, &b)?,
    ];
    let plan = DeviceRequestPlan::new(Profile::Iso2021, &docs, None)?;
    let request = encode_device_request::<4096>(&plan)?;
    let response = UnverifiedDeviceResponse::parse::<4096>(FIXED, Encoding::Iso2021)?;
    let doc = response.document_at(0)?.ok_or(TestError::Missing)?;
    assert_eq!(
        match_document_disclosures(&request, Id::new(0), &doc)?.uncovered_element_count(),
        0
    );
    assert_eq!(
        match_document_disclosures(&request, Id::new(1), &doc)?.uncovered_element_count(),
        1
    );
    Ok(())
}
