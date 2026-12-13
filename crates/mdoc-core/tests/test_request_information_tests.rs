// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact contexts, profile separation and bounded metadata-generation policy.
#[path = "support/create_request_information.rs"]
mod support;
use mdoc_core::{
    DeviceRequestPlan, DocumentRequestId as Id, DocumentRequestInfo, DocumentRequestOptions,
    ErrorReason, IsoEncodingProfile as Encoding, ReaderError, RequestExtension, RequestExtensions,
    RequestInfoErrorReason as Reason, RequestInformation, RequestPlanErrorReason,
    RequestPlanProfile as Profile, RequestedIssuerIdentifier,
};
use support::with_plan;

fn failure<T>(result: Result<T, ReaderError>, expected: Reason) {
    assert_eq!(
        result.err().map(ReaderError::reason),
        Some(ErrorReason::RequestInfo(expected))
    );
}
fn options() -> DocumentRequestOptions<'static> {
    DocumentRequestOptions {
        maximum_response_size: Some(0),
        ..DocumentRequestOptions::default()
    }
}

#[test]
fn empty_2021_document_info_is_distinct_from_omission_and_draft_empty() -> Result<(), ReaderError> {
    with_plan(Profile::Iso2021, 1, |plan| {
        let documents = [DocumentRequestInfo::new(
            plan,
            Id::new(0),
            DocumentRequestOptions::default(),
        )?];
        let information = RequestInformation::new(plan, &documents, None)?;
        assert_eq!(information.documents().len(), 1);
        assert!(core::ptr::eq(information.request_plan(), plan));
        assert_eq!(information.wire_version(), "1.0");
        failure(
            DocumentRequestInfo::new(plan, Id::new(0), options()),
            Reason::DraftProfileRequired,
        );
        let entries = [RequestExtension::new("app", b"\xf5", Encoding::Iso2021)?];
        let extensions = RequestExtensions::new(&entries, Encoding::Iso2021)?;
        failure(
            RequestInformation::new(plan, &[], Some(&extensions)),
            Reason::DraftProfileRequired,
        );
        Ok(())
    })?;
    with_plan(Profile::Edition2Draft, 1, |plan| {
        failure(
            DocumentRequestInfo::new(plan, Id::new(0), DocumentRequestOptions::default()),
            Reason::EmptyDocumentInfo,
        );
        let empty = RequestExtensions::new(&[], Encoding::Edition2Draft)?;
        failure(
            DocumentRequestInfo::new(
                plan,
                Id::new(0),
                DocumentRequestOptions {
                    extensions: Some(&empty),
                    ..DocumentRequestOptions::default()
                },
            ),
            Reason::EmptyDocumentInfo,
        );
        failure(
            RequestInformation::new(plan, &[], Some(&empty)),
            Reason::EmptyDeviceInfo,
        );
        Ok(())
    })
}

#[test]
fn exact_plan_index_and_unique_metadata_are_required() -> Result<(), ReaderError> {
    with_plan(Profile::Edition2Draft, 2, |plan| {
        let same_bytes = DeviceRequestPlan::new(plan.profile(), plan.documents(), None)?;
        let wrong = [DocumentRequestInfo::new(
            &same_bytes,
            Id::new(0),
            options(),
        )?];
        failure(
            RequestInformation::new(plan, &wrong, None),
            Reason::ContextMismatch,
        );
        let duplicate = [
            DocumentRequestInfo::new(plan, Id::new(0), options())?,
            DocumentRequestInfo::new(plan, Id::new(0), options())?,
        ];
        failure(
            RequestInformation::new(plan, &duplicate, None),
            Reason::DuplicateDocument,
        );
        let too_many = [
            DocumentRequestInfo::new(plan, Id::new(0), options())?,
            DocumentRequestInfo::new(plan, Id::new(1), options())?,
            DocumentRequestInfo::new(plan, Id::new(0), options())?,
        ];
        failure(
            RequestInformation::new(plan, &too_many, None),
            Reason::ResourceLimit,
        );
        assert_eq!(
            DocumentRequestInfo::new(plan, Id::new(u64::MAX), options())
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::RequestPlan(
                RequestPlanErrorReason::DocumentReferenceOutOfRange
            ))
        );
        let ordered = [
            DocumentRequestInfo::new(plan, Id::new(1), options())?,
            DocumentRequestInfo::new(plan, Id::new(0), options())?,
        ];
        let info = RequestInformation::new(plan, &ordered, None)?;
        assert_eq!(info.documents()[0].document_id().value(), 1);
        Ok(())
    })
}

#[test]
fn issuer_filters_are_bounded_unique_content_not_fixed_digest_sizes() -> Result<(), ReaderError> {
    failure(
        RequestedIssuerIdentifier::new(&[]),
        Reason::IssuerIdentifierLength,
    );
    failure(
        RequestedIssuerIdentifier::new(&[0; 1025]),
        Reason::IssuerIdentifierLength,
    );
    assert_eq!(
        RequestedIssuerIdentifier::new(&[1; 1024])?.as_bytes().len(),
        1024
    );
    with_plan(Profile::Edition2Draft, 1, |plan| {
        failure(
            DocumentRequestInfo::new(
                plan,
                Id::new(0),
                DocumentRequestOptions {
                    issuer_identifiers: Some(&[]),
                    ..DocumentRequestOptions::default()
                },
            ),
            Reason::EmptyIssuerIdentifiers,
        );
        let issuers = [
            RequestedIssuerIdentifier::new(b"x")?,
            RequestedIssuerIdentifier::new(b"x")?,
        ];
        failure(
            DocumentRequestInfo::new(
                plan,
                Id::new(0),
                DocumentRequestOptions {
                    issuer_identifiers: Some(&issuers),
                    ..DocumentRequestOptions::default()
                },
            ),
            Reason::DuplicateIssuerIdentifier,
        );
        let bytes = (0..33u8).map(|v| [v]).collect::<Vec<_>>();
        let issuers = bytes
            .iter()
            .map(|v| RequestedIssuerIdentifier::new(v))
            .collect::<Result<Vec<_>, _>>()?;
        DocumentRequestInfo::new(
            plan,
            Id::new(0),
            DocumentRequestOptions {
                issuer_identifiers: Some(&issuers[..32]),
                ..DocumentRequestOptions::default()
            },
        )?;
        failure(
            DocumentRequestInfo::new(
                plan,
                Id::new(0),
                DocumentRequestOptions {
                    issuer_identifiers: Some(&issuers),
                    ..DocumentRequestOptions::default()
                },
            ),
            Reason::ResourceLimit,
        );
        Ok(())
    })
}

#[test]
fn opaque_extensions_cannot_shadow_reserved_semantic_fields() -> Result<(), ReaderError> {
    with_plan(Profile::Edition2Draft, 1, |plan| {
        for key in [
            "alternativeDataElements",
            "issuerIdentifiers",
            "uniqueDocSetRequired",
            "maximumResponseSize",
            "zkRequest",
            "docResponseEncryption",
        ] {
            let entries = [RequestExtension::new(
                key,
                b"\xf5",
                Encoding::Edition2Draft,
            )?];
            let extensions = RequestExtensions::new(&entries, Encoding::Edition2Draft)?;
            failure(
                DocumentRequestInfo::new(
                    plan,
                    Id::new(0),
                    DocumentRequestOptions {
                        extensions: Some(&extensions),
                        ..DocumentRequestOptions::default()
                    },
                ),
                Reason::ReservedExtensionKey,
            );
        }
        let entries = [RequestExtension::new(
            "useCases",
            b"\xf5",
            Encoding::Edition2Draft,
        )?];
        let extensions = RequestExtensions::new(&entries, Encoding::Edition2Draft)?;
        failure(
            RequestInformation::new(plan, &[], Some(&extensions)),
            Reason::ReservedExtensionKey,
        );
        let entries = [RequestExtension::new("app", b"\xf5", Encoding::Iso2021)?];
        let extensions = RequestExtensions::new(&entries, Encoding::Iso2021)?;
        failure(
            DocumentRequestInfo::new(
                plan,
                Id::new(0),
                DocumentRequestOptions {
                    extensions: Some(&extensions),
                    ..DocumentRequestOptions::default()
                },
            ),
            Reason::ProfileMismatch,
        );
        failure(
            RequestInformation::new(plan, &[], Some(&extensions)),
            Reason::ProfileMismatch,
        );
        Ok(())
    })
}

#[test]
fn extension_keys_profiles_counts_and_aggregate_bytes_are_checked() -> Result<(), ReaderError> {
    failure(
        RequestExtension::new(&"k".repeat(257), b"\xf4", Encoding::Iso2021),
        Reason::ExtensionKeyLength,
    );
    RequestExtension::new(&"k".repeat(256), b"\xf4", Encoding::Iso2021)?;
    RequestExtension::new("", b"\xf4", Encoding::Iso2021)?;
    let duplicate = [
        RequestExtension::new("x", b"\xf4", Encoding::Iso2021)?,
        RequestExtension::new("x", b"\xf5", Encoding::Iso2021)?,
    ];
    failure(
        RequestExtensions::new(&duplicate, Encoding::Iso2021),
        Reason::DuplicateExtensionKey,
    );
    failure(
        RequestExtensions::new(&duplicate[..1], Encoding::Edition2Draft),
        Reason::ProfileMismatch,
    );
    let keys = (0..17).map(|v| format!("k{v}")).collect::<Vec<_>>();
    let entries = keys
        .iter()
        .map(|v| RequestExtension::new(v, b"\xf4", Encoding::Iso2021))
        .collect::<Result<Vec<_>, _>>()?;
    RequestExtensions::new(&entries[..16], Encoding::Iso2021)?;
    failure(
        RequestExtensions::new(&entries, Encoding::Iso2021),
        Reason::ResourceLimit,
    );
    let mut encoded = vec![0; 65536];
    encoded[..3].copy_from_slice(b"\x59\xff\xfd");
    let entries = keys[..5]
        .iter()
        .map(|v| RequestExtension::new(v, &encoded, Encoding::Iso2021))
        .collect::<Result<Vec<_>, _>>()?;
    RequestExtensions::new(&entries[..4], Encoding::Iso2021)?;
    failure(
        RequestExtensions::new(&entries, Encoding::Iso2021),
        Reason::ResourceLimit,
    );
    let oversized = vec![0; 65537];
    assert_eq!(
        RequestExtension::new("x", &oversized, Encoding::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

#[test]
fn alternatives_cannot_be_retargeted_to_an_equal_document_or_plan() -> Result<(), ReaderError> {
    use mdoc_core::{
        DocumentElementAlternatives, ElementAlternativeRule, ElementAlternativeSet,
        ElementIdentifier, ElementReference, Namespace,
    };
    with_plan(Profile::Edition2Draft, 2, |plan| {
        let ns = Namespace::new("org.example")?;
        let selected = ElementIdentifier::new("age_over_18")?;
        let age = ElementIdentifier::new("age_in_years")?;
        let source = ElementReference::new(&ns, &selected);
        let targets = [ElementReference::new(&ns, &age)];
        let sets = [ElementAlternativeSet::new(&targets)?];
        let rules = [ElementAlternativeRule::new(
            plan.document(Id::new(0))?,
            &source,
            &sets,
        )?];
        let alternatives = DocumentElementAlternatives::new(plan, Id::new(0), &rules)?;
        failure(
            DocumentRequestInfo::new(
                plan,
                Id::new(1),
                DocumentRequestOptions {
                    alternatives: Some(&alternatives),
                    ..DocumentRequestOptions::default()
                },
            ),
            Reason::ContextMismatch,
        );
        let other = DeviceRequestPlan::new(plan.profile(), plan.documents(), None)?;
        failure(
            DocumentRequestInfo::new(
                &other,
                Id::new(0),
                DocumentRequestOptions {
                    alternatives: Some(&alternatives),
                    ..DocumentRequestOptions::default()
                },
            ),
            Reason::ContextMismatch,
        );
        Ok(())
    })
}
