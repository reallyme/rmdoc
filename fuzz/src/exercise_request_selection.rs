// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use mdoc_core::{
    DisclosureRequest, DocumentType, ElementIdentifier, ErrorReason, MAX_REQUEST_ELEMENTS,
    MAX_REQUEST_ELEMENTS_PER_NAMESPACE, MAX_REQUEST_NAMESPACES, Namespace, ReaderError,
    RequestErrorReason, RequestedElement, RequestedNamespace, RetentionIntent,
};

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

fn fixed_failure<T>(result: &Result<T, ReaderError>) -> Option<ErrorReason> {
    result.as_ref().err().map(|error| error.reason())
}

/// Exercise bounded disclosure selections using a synthetic, non-CBOR input schema.
///
/// The first two bytes select namespace count and whether names repeat. Remaining
/// byte pairs select synthetic element numbers and retention flags. Staging is
/// capped just above each model limit; identifier owners zeroize their strings.
/// The oracle uses an independent set/cardinality and multiplication check.
///
/// # Errors
/// Returns fixed preservation, rejection-domain or synthetic-schema failures.
pub fn exercise_request_selection(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let mut fields = input.iter();
    let namespace_count = usize::from(fields.next().copied().unwrap_or(0)).min(
        MAX_REQUEST_NAMESPACES
            .checked_add(1)
            .ok_or(InvariantReason::InvalidSchema)?,
    );
    let repeated_namespace = fields.next().copied().unwrap_or(0) & 1 != 0;
    let data = fields.as_slice();
    let staging_limit = MAX_REQUEST_ELEMENTS_PER_NAMESPACE
        .checked_add(1)
        .ok_or(InvariantReason::InvalidSchema)?;
    let codes: Vec<(u8, bool)> = data
        .chunks(2)
        .take(staging_limit)
        .map(|pair| {
            (
                pair.first().copied().unwrap_or(0),
                pair.get(1).copied().unwrap_or(0) & 1 != 0,
            )
        })
        .collect();
    let identifiers: Vec<ElementIdentifier> = codes
        .iter()
        .map(|(code, _)| ElementIdentifier::new(&format!("synthetic_{code}")))
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let elements: Vec<RequestedElement<'_>> = identifiers
        .iter()
        .zip(&codes)
        .map(|(identifier, (_, flag))| {
            RequestedElement::new(
                identifier,
                if *flag {
                    RetentionIntent::IntendToRetain
                } else {
                    RetentionIntent::TransactionOnly
                },
            )
        })
        .collect();
    let namespace =
        Namespace::new("synthetic.namespace").map_err(|_| InvariantReason::InvalidSchema)?;
    let distinct: BTreeSet<u8> = codes.iter().map(|(code, _)| *code).collect();
    let expected = if elements.is_empty() {
        Some(RequestErrorReason::EmptyElements)
    } else if elements.len() > MAX_REQUEST_ELEMENTS_PER_NAMESPACE {
        Some(RequestErrorReason::TooManyElements)
    } else if distinct.len() != elements.len() {
        Some(RequestErrorReason::DuplicateElement)
    } else {
        None
    };
    let group = RequestedNamespace::new(&namespace, &elements);
    if fixed_failure(&group) != expected.map(ErrorReason::Request) {
        return Err(InvariantReason::RejectionReason.into());
    }
    let Ok(group) = group else {
        return Ok(());
    };
    if group.elements().as_ptr() != elements.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    for (element, (_, expected)) in group.elements().iter().zip(&codes) {
        if element.retention().intends_to_retain() != *expected {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    let namespace_names: Vec<Namespace> = (0..namespace_count)
        .map(|index| {
            let number = if repeated_namespace { 0 } else { index };
            Namespace::new(&format!("synthetic.namespace_{number}"))
        })
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let groups: Vec<RequestedNamespace<'_>> = namespace_names
        .iter()
        .map(|name| RequestedNamespace::new(name, &elements))
        .collect::<Result<_, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let doc =
        DocumentType::new("synthetic.document").map_err(|_| InvariantReason::InvalidSchema)?;
    let total = namespace_count
        .checked_mul(elements.len())
        .ok_or(InvariantReason::InvalidSchema)?;
    let expected = if groups.is_empty() {
        Some(RequestErrorReason::EmptyNamespaces)
    } else if groups.len() > MAX_REQUEST_NAMESPACES {
        Some(RequestErrorReason::TooManyNamespaces)
    } else if total > MAX_REQUEST_ELEMENTS {
        Some(RequestErrorReason::TooManyTotalElements)
    } else if repeated_namespace && namespace_count > 1 {
        Some(RequestErrorReason::DuplicateNamespace)
    } else {
        None
    };
    let result = DisclosureRequest::new(&doc, &groups);
    if fixed_failure(&result) != expected.map(ErrorReason::Request) {
        return Err(InvariantReason::RejectionReason.into());
    }
    if let Ok(request) = result {
        if request.element_count() != total
            || request.namespaces().as_ptr() != groups.as_ptr()
            || !core::ptr::eq(request.document_type(), &doc)
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let absent_namespace = Namespace::new("synthetic.missing_namespace")
            .map_err(|_| InvariantReason::InvalidSchema)?;
        let absent_element = ElementIdentifier::new("synthetic.missing_element")
            .map_err(|_| InvariantReason::InvalidSchema)?;
        for group in request.namespaces() {
            if request
                .requested_element(group.namespace(), &absent_element)
                .is_some()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            for element in group.elements() {
                let found = request
                    .requested_element(group.namespace(), element.identifier())
                    .ok_or(InvariantReason::BytePreservation)?;
                if !core::ptr::eq(found, element)
                    || request
                        .requested_element(&absent_namespace, element.identifier())
                        .is_some()
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
            }
        }
        let documents = [request];
        for profile in [
            mdoc_core::RequestPlanProfile::Iso2021,
            mdoc_core::RequestPlanProfile::Edition2Draft,
        ] {
            let plan = mdoc_core::DeviceRequestPlan::new(profile, &documents, None)
                .map_err(|_| InvariantReason::InvalidSchema)?;
            crate::exercise_request_encoding::check_encoded_plan(&plan)?;
        }
    }
    Ok(())
}
