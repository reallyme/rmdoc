// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disclosure minimization and explicit retention policy regressions.
use mdoc_core::{
    DisclosureRequest, DocumentType, ElementIdentifier, Namespace, RequestedElement,
    RequestedNamespace, RetentionIntent,
};
use mdoc_mdl::{
    ISO_MDL_NAMESPACE, MDL_DOCUMENT_TYPE, MdlError, MdlErrorReason, MdlRetentionPolicy,
    validate_mdl_disclosure_request,
};
#[test]
fn two_age_requests_allowed_three_rejected_and_namespaces_distinct() -> Result<(), MdlError> {
    let doc = DocumentType::new(MDL_DOCUMENT_TYPE)?;
    let iso = Namespace::new(ISO_MDL_NAMESPACE)?;
    let names = [
        ElementIdentifier::new("age_over_18")?,
        ElementIdentifier::new("age_over_21")?,
        ElementIdentifier::new("age_over_65")?,
    ];
    let elements = names
        .iter()
        .map(|name| RequestedElement::new(name, RetentionIntent::TransactionOnly))
        .collect::<Vec<_>>();
    for (count, expected) in [
        (1, None),
        (2, None),
        (3, Some(MdlErrorReason::TooManyAgeRequests)),
    ] {
        let namespaces = [RequestedNamespace::new(&iso, &elements[..count])?];
        let request = DisclosureRequest::new(&doc, &namespaces)?;
        assert_eq!(
            validate_mdl_disclosure_request(&request, MdlRetentionPolicy::Forbid)
                .err()
                .map(MdlError::reason),
            expected
        );
    }
    let other = Namespace::new("org.example.age")?;
    let namespaces = [RequestedNamespace::new(&other, &elements)?];
    validate_mdl_disclosure_request(
        &DisclosureRequest::new(&doc, &namespaces)?,
        MdlRetentionPolicy::Forbid,
    )?;
    Ok(())
}
#[test]
fn retention_requires_selected_legal_basis_and_bad_reserved_age_is_rejected() -> Result<(), MdlError>
{
    let doc = DocumentType::new(MDL_DOCUMENT_TYPE)?;
    let namespace = Namespace::new(ISO_MDL_NAMESPACE)?;
    for (name, intent, reason) in [
        (
            "family_name",
            RetentionIntent::IntendToRetain,
            MdlErrorReason::RetentionNotAuthorized,
        ),
        (
            "age_over_1",
            RetentionIntent::TransactionOnly,
            MdlErrorReason::InvalidAgeThreshold,
        ),
    ] {
        let name = ElementIdentifier::new(name)?;
        let elements = [RequestedElement::new(&name, intent)];
        let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
        let request = DisclosureRequest::new(&doc, &namespaces)?;
        assert_eq!(
            validate_mdl_disclosure_request(&request, MdlRetentionPolicy::Forbid)
                .err()
                .map(MdlError::reason),
            Some(reason)
        );
        if intent == RetentionIntent::IntendToRetain {
            validate_mdl_disclosure_request(
                &request,
                MdlRetentionPolicy::AuthorizedByUnionOrNationalLaw,
            )?;
        }
    }
    Ok(())
}
