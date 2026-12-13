// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::support::TestError;
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentType, ElementIdentifier, Namespace,
    RequestPlanProfile, RequestedElement, RequestedNamespace, RetentionIntent,
    encode_device_request,
};
pub fn with_plan<T>(
    draft: bool,
    queries: &[&[&str]],
    run: impl FnOnce(&mdoc_core::EncodedDeviceRequest<'_>) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let kind = DocumentType::new(mdoc_mdl::MDL_DOCUMENT_TYPE)?;
    let ns = Namespace::new(mdoc_mdl::ISO_MDL_NAMESPACE)?;
    let names = queries
        .iter()
        .map(|names| {
            names
                .iter()
                .map(|name| ElementIdentifier::new(name))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let elements = names
        .iter()
        .map(|names| {
            names
                .iter()
                .map(|name| RequestedElement::new(name, RetentionIntent::TransactionOnly))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let namespaces = elements
        .iter()
        .map(|elements| Ok([RequestedNamespace::new(&ns, elements)?]))
        .collect::<Result<Vec<_>, mdoc_core::ReaderError>>()?;
    let documents = namespaces
        .iter()
        .map(|namespaces| DisclosureRequest::new(&kind, namespaces))
        .collect::<Result<Vec<_>, _>>()?;
    let plan = DeviceRequestPlan::new(
        if draft {
            RequestPlanProfile::Edition2Draft
        } else {
            RequestPlanProfile::Iso2021
        },
        &documents,
        None,
    )?;
    run(&encode_device_request::<65536>(&plan)?)
}
