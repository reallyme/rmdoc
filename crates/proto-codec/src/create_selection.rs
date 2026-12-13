// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DisclosureRequest, DocumentType, ElementIdentifier, MAX_REQUEST_ELEMENTS,
    MAX_REQUEST_ELEMENTS_PER_NAMESPACE, MAX_REQUEST_NAMESPACES, MAX_REQUEST_PLAN_DOCUMENTS,
    MAX_REQUEST_PLAN_ELEMENTS, Namespace, RequestedElement, RequestedNamespace, RetentionIntent,
};

use crate::RequestError;
use crate::define_request_error::from_core;
use crate::v1::{DocumentSelection, RequestErrorReason as Reason, RetentionIntent as Intent};

pub(crate) fn collect_bounded<I, T>(
    items: I,
    limit: usize,
    convert: impl FnMut(I::Item) -> Result<T, RequestError>,
) -> Result<Vec<T>, RequestError>
where
    I: ExactSizeIterator,
{
    if items.len() > limit {
        return Err(Reason::InputLimit.into());
    }
    let mut values = Vec::new();
    values
        .try_reserve_exact(items.len())
        .map_err(|_| Reason::AllocationFailed)?;
    for value in items.map(convert) {
        values.push(value?);
    }
    Ok(values)
}

pub(crate) struct NamespaceInput {
    namespace: Namespace,
    elements: Vec<SelectedElement>,
}

struct SelectedElement {
    identifier: ElementIdentifier,
    retention: RetentionIntent,
}

pub(crate) struct DocumentInput {
    document_type: DocumentType,
    namespaces: Vec<NamespaceInput>,
}

fn copy_element(element: &crate::v1::ElementSelection) -> Result<SelectedElement, RequestError> {
    let retention = match element.retention.as_known() {
        Some(Intent::TransactionOnly) => RetentionIntent::TransactionOnly,
        Some(Intent::IntendToRetain) => RetentionIntent::IntendToRetain,
        Some(Intent::Unspecified) | None => return Err(Reason::InvalidSelection.into()),
    };
    Ok(SelectedElement {
        identifier: ElementIdentifier::new(&element.identifier).map_err(from_core)?,
        retention,
    })
}

pub(crate) fn copy_selection(
    documents: &[DocumentSelection],
) -> Result<Vec<DocumentInput>, RequestError> {
    let mut plan_elements = 0usize;
    collect_bounded(documents.iter(), MAX_REQUEST_PLAN_DOCUMENTS, |document| {
        let document_type = DocumentType::new(&document.document_type).map_err(from_core)?;
        let mut document_elements = 0usize;
        let namespaces =
            collect_bounded(document.namespaces.iter(), MAX_REQUEST_NAMESPACES, |ns| {
                let count = ns.elements.len();
                document_elements = document_elements
                    .checked_add(count)
                    .ok_or(Reason::InputLimit)?;
                plan_elements = plan_elements.checked_add(count).ok_or(Reason::InputLimit)?;
                if document_elements > MAX_REQUEST_ELEMENTS
                    || plan_elements > MAX_REQUEST_PLAN_ELEMENTS
                {
                    return Err(Reason::InputLimit.into());
                }
                Ok(NamespaceInput {
                    namespace: Namespace::new(&ns.namespace).map_err(from_core)?,
                    elements: collect_bounded(
                        ns.elements.iter(),
                        MAX_REQUEST_ELEMENTS_PER_NAMESPACE,
                        copy_element,
                    )?,
                })
            })?;
        Ok(DocumentInput {
            document_type,
            namespaces,
        })
    })
}

// Build each borrow layer over the preceding owners so the core validates
// the original order and holds stable references through encoding.
type DocumentElements<'a> = Vec<Vec<RequestedElement<'a>>>;

pub(crate) fn borrow_elements(
    documents: &[DocumentInput],
) -> Result<Vec<DocumentElements<'_>>, RequestError> {
    collect_bounded(documents.iter(), MAX_REQUEST_PLAN_DOCUMENTS, |document| {
        collect_bounded(document.namespaces.iter(), MAX_REQUEST_NAMESPACES, |ns| {
            collect_bounded(
                ns.elements.iter(),
                MAX_REQUEST_ELEMENTS_PER_NAMESPACE,
                |element| {
                    Ok(RequestedElement::new(
                        &element.identifier,
                        element.retention,
                    ))
                },
            )
        })
    })
}

pub(crate) fn borrow_namespaces<'a>(
    documents: &'a [DocumentInput],
    elements: &'a [DocumentElements<'a>],
) -> Result<Vec<Vec<RequestedNamespace<'a>>>, RequestError> {
    collect_bounded(
        documents.iter().zip(elements),
        MAX_REQUEST_PLAN_DOCUMENTS,
        |(document, fields)| {
            collect_bounded(
                document.namespaces.iter().zip(fields),
                MAX_REQUEST_NAMESPACES,
                |(ns, elements)| {
                    RequestedNamespace::new(&ns.namespace, elements).map_err(from_core)
                },
            )
        },
    )
}

pub(crate) fn bind_documents<'a>(
    documents: &'a [DocumentInput],
    namespaces: &'a [Vec<RequestedNamespace<'a>>],
) -> Result<Vec<DisclosureRequest<'a>>, RequestError> {
    collect_bounded(
        documents.iter().zip(namespaces),
        MAX_REQUEST_PLAN_DOCUMENTS,
        |(doc, namespaces)| {
            DisclosureRequest::new(&doc.document_type, namespaces).map_err(from_core)
        },
    )
}
