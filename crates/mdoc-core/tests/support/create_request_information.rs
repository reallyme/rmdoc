// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentType, ElementIdentifier, Namespace, ReaderError,
    RequestPlanProfile, RequestedElement, RequestedNamespace, RetentionIntent,
};

pub fn with_plan<T>(
    profile: RequestPlanProfile,
    count: usize,
    test: impl FnOnce(&DeviceRequestPlan<'_>) -> Result<T, ReaderError>,
) -> Result<T, ReaderError> {
    let doc = DocumentType::new("example.id")?;
    let namespace = Namespace::new("org.example")?;
    let identifier = ElementIdentifier::new("age_over_18")?;
    let elements = [RequestedElement::new(
        &identifier,
        RetentionIntent::TransactionOnly,
    )];
    let groups = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = (0..count)
        .map(|_| DisclosureRequest::new(&doc, &groups))
        .collect::<Result<Vec<_>, _>>()?;
    let plan = DeviceRequestPlan::new(profile, &documents, None)?;
    test(&plan)
}
