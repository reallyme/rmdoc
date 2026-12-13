// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentSet, DocumentType,
    ElementIdentifier, Namespace, ReaderError, RequestPlanProfile, RequestUseCase,
    RequestedElement, RequestedNamespace, RetentionIntent, StandardPurposeHint, UseCaseRequirement,
};

pub fn with_plan<T>(
    profile: RequestPlanProfile,
    count: usize,
    info: bool,
    test: impl FnOnce(&DeviceRequestPlan<'_>) -> Result<T, ReaderError>,
) -> Result<T, ReaderError> {
    let doc = DocumentType::new("example.id")?;
    let namespace = Namespace::new("org.example")?;
    let z = ElementIdentifier::new("z")?;
    let a = ElementIdentifier::new("a")?;
    let elements = [
        RequestedElement::new(&z, RetentionIntent::IntendToRetain),
        RequestedElement::new(&a, RetentionIntent::TransactionOnly),
    ];
    let groups = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = (0..count)
        .map(|_| DisclosureRequest::new(&doc, &groups))
        .collect::<Result<Vec<_>, _>>()?;
    let ids = [DocumentRequestId::new(0)];
    let sets = [DocumentSet::new(&ids)?];
    let cases = [RequestUseCase::new(
        UseCaseRequirement::Mandatory,
        &sets,
        Some(StandardPurposeHint::AgeVerification),
    )?];
    let plan = DeviceRequestPlan::new(profile, &documents, info.then_some(&cases))?;
    test(&plan)
}
