// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason as Reason};
use mdoc_core::{
    DeviceRequestPlan, DisclosureOrigin, DisclosureRequest, DocumentElementAlternatives,
    DocumentRequestId as Id, DocumentRequestInfo, DocumentRequestOptions, DocumentType,
    ElementAlternativeRule, ElementAlternativeSet, ElementIdentifier, ElementReference,
    IsoEncodingProfile, Namespace, RequestInformation, RequestPlanProfile, RequestedElement,
    RequestedNamespace, RetentionIntent, encode_device_request_with_info,
    match_document_disclosures,
};
use mdoc_mdl::{
    ISO_MDL_NAMESPACE as NS, MDL_DOCUMENT_TYPE as DOC, MdlDocument, MdlProfileReceipt,
    ProfileErrorReason, bind_mdl_profile_age, match_mdl_age_disclosures,
};

// Called only after real issuer signature/digest/validity and explicit profile
// policy succeed in the existing arbitrary-response oracle. No success flag can
// construct that sealed receipt. Synthetic trust providers remain test fixtures.
pub(crate) fn check(
    receipt: &MdlProfileReceipt<'_>,
    query: u8,
    controls: u8,
) -> Result<(), InvariantError> {
    let mdl = receipt.claims().mdl();
    let doc = mdl.document();
    let draft = doc.response().encoding_profile() == IsoEncodingProfile::Edition2Draft;
    let alternative = draft && controls & 128 != 0;
    let kind = DocumentType::new(DOC).map_err(|_| Reason::InvalidSchema)?;
    let ns = Namespace::new(NS).map_err(|_| Reason::InvalidSchema)?;
    let name = format!("age_over_{:02}", query % 100);
    let target = ElementIdentifier::new(&name).map_err(|_| Reason::InvalidSchema)?;
    let height = ElementIdentifier::new("height").map_err(|_| Reason::InvalidSchema)?;
    let elements = [RequestedElement::new(
        if alternative { &height } else { &target },
        RetentionIntent::TransactionOnly,
    )];
    let namespaces = [RequestedNamespace::new(&ns, &elements).map_err(|_| Reason::InvalidSchema)?];
    let documents =
        [DisclosureRequest::new(&kind, &namespaces).map_err(|_| Reason::InvalidSchema)?];
    let plan = DeviceRequestPlan::new(
        if draft {
            RequestPlanProfile::Edition2Draft
        } else {
            RequestPlanProfile::Iso2021
        },
        &documents,
        None,
    )
    .map_err(|_| Reason::InvalidSchema)?;
    let source = ElementReference::new(&ns, &height);
    let targets = [ElementReference::new(&ns, &target)];
    let sets = [ElementAlternativeSet::new(&targets).map_err(|_| Reason::InvalidSchema)?];
    let rule = if alternative {
        Some(
            ElementAlternativeRule::new(&documents[0], &source, &sets)
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let alternatives = if alternative {
        Some(
            DocumentElementAlternatives::new(&plan, Id::new(0), rule.as_slice())
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let metadata = if let Some(alternatives) = &alternatives {
        Some(
            DocumentRequestInfo::new(
                &plan,
                Id::new(0),
                DocumentRequestOptions {
                    alternatives: Some(alternatives),
                    ..DocumentRequestOptions::default()
                },
            )
            .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let information = RequestInformation::new(&plan, metadata.as_slice(), None)
        .map_err(|_| Reason::InvalidSchema)?;
    let request =
        encode_device_request_with_info::<4096>(&information).map_err(|_| Reason::InvalidSchema)?;
    let generic = match_document_disclosures(&request, Id::new(0), doc)
        .map_err(|_| Reason::ProviderFailure)?;
    let ages = match_mdl_age_disclosures(&generic, mdl).map_err(|_| Reason::ProviderFailure)?;
    let binding = if alternative {
        ages.alternative_age(0, 0, 0)
    } else {
        ages.requested_age(0, 0)
    }
    .map_err(|_| Reason::ProviderFailure)?;
    let authenticated =
        bind_mdl_profile_age(&binding, receipt).map_err(|_| Reason::ProviderFailure)?;
    if authenticated
        .conclusion()
        .map_err(|_| Reason::ProviderFailure)?
        != binding.conclusion().map_err(|_| Reason::ProviderFailure)?
        || authenticated.attested_at()
            != receipt
                .claims()
                .authenticated_mso()
                .validity_info
                .valid_from
        || !core::ptr::eq(authenticated.age_binding(), &binding)
        || !core::ptr::eq(authenticated.profile_receipt(), receipt)
        || !core::ptr::eq(authenticated.age_binding().source_selection(), &elements[0])
    {
        return Err(Reason::BytePreservation.into());
    }
    match (
        authenticated
            .witness()
            .map_err(|_| Reason::ProviderFailure)?,
        binding.witness().map_err(|_| Reason::ProviderFailure)?,
    ) {
        (None, None) => {}
        (Some(actual), Some(original)) => {
            if actual.origin() != DisclosureOrigin::Issuer
                || actual.value_cbor() != original.value_cbor()
                || actual.value_cbor().as_ptr() != original.value_cbor().as_ptr()
                || actual.identifier() != original.identifier()
                || !core::ptr::eq(actual.owner(), &generic)
            {
                return Err(Reason::BytePreservation.into());
            }
        }
        _ => return Err(Reason::BytePreservation.into()),
    }
    let alias = MdlDocument::parse(doc).map_err(|_| Reason::ProviderFailure)?;
    let alias_ages =
        match_mdl_age_disclosures(&generic, &alias).map_err(|_| Reason::ProviderFailure)?;
    let alias_binding = if alternative {
        alias_ages.alternative_age(0, 0, 0)
    } else {
        alias_ages.requested_age(0, 0)
    }
    .map_err(|_| Reason::ProviderFailure)?;
    if bind_mdl_profile_age(&alias_binding, receipt)
        .err()
        .map(|e| e.reason())
        != Some(ProfileErrorReason::ContextMismatch)
    {
        return Err(Reason::RejectionReason.into());
    }
    Ok(())
}
