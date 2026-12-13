// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent fixed bytes, protection, version and local budget boundaries.
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentSet, DocumentType,
    ElementIdentifier, EncodedDeviceRequest, ErrorReason, IsoEncodingProfile, Namespace,
    ReaderError, RequestEncodingErrorReason, RequestPlanProfile, RequestUseCase, RequestedElement,
    RequestedNamespace, RetentionIntent, StandardPurposeHint, UseCaseRequirement,
    encode_device_request, validate_iso_value,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};

const COMMON: &[u8] = include_bytes!("../../../vectors/requests/common.cbor");
const DRAFT: &[u8] = include_bytes!("../../../vectors/requests/draft-use-case.cbor");
assert_impl_all!(EncodedDeviceRequest<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
assert_not_impl_any!(EncodedDeviceRequest<'static>:Clone,Copy,core::fmt::Display);

fn fixed_plan<T>(
    profile: RequestPlanProfile,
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
    let mut documents = vec![DisclosureRequest::new(&doc, &groups)?];
    if info {
        documents.push(DisclosureRequest::new(&doc, &groups)?);
    }
    let ids = [DocumentRequestId::new(1), DocumentRequestId::new(0)];
    let sets = [DocumentSet::new(&ids)?];
    let cases = [RequestUseCase::new(
        UseCaseRequirement::Mandatory,
        &sets,
        Some(StandardPurposeHint::AgeVerification),
    )?];
    let plan = DeviceRequestPlan::new(profile, &documents, info.then_some(&cases))?;
    test(&plan)
}

#[test]
fn common_request_matches_manual_bytes_for_both_profiles() -> Result<(), ReaderError> {
    for profile in [
        RequestPlanProfile::Iso2021,
        RequestPlanProfile::Edition2Draft,
    ] {
        fixed_plan(profile, false, |plan| {
            let encoded = encode_device_request::<4096>(plan)?;
            assert_eq!(encoded.as_encoded(), COMMON);
            assert!(core::ptr::eq(encoded.plan(), plan));
            assert_eq!(encoded.plan().wire_version(), "1.0");
            assert_eq!(format!("{encoded:?}"), "EncodedDeviceRequest(REDACTED)");
            validate_iso_value::<4096>(encoded.as_encoded(), IsoEncodingProfile::Edition2Draft)?;
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn draft_info_wrapper_and_original_reversed_indices_match_manual_bytes() -> Result<(), ReaderError>
{
    fixed_plan(RequestPlanProfile::Edition2Draft, true, |plan| {
        let encoded = encode_device_request::<4096>(plan)?;
        assert_eq!(encoded.as_encoded(), DRAFT);
        assert_eq!(encoded.plan().wire_version(), "1.1");
        assert_eq!(encoded.plan().documents().len(), 2);
        assert_eq!(encoded.plan().reference_count(), 2);
        validate_iso_value::<4096>(encoded.as_encoded(), IsoEncodingProfile::Edition2Draft)?;
        Ok(())
    })
}

#[test]
fn exact_and_short_output_budgets_have_stable_typed_failures() -> Result<(), ReaderError> {
    fixed_plan(RequestPlanProfile::Iso2021, false, |plan| {
        // Manual vector is 95 bytes; the enclosing request exceeds each component.
        assert_eq!(COMMON.len(), 95);
        assert_eq!(encode_device_request::<95>(plan)?.as_encoded(), COMMON);
        for reason in [
            encode_device_request::<94>(plan).err(),
            encode_device_request::<0>(plan).err(),
            encode_device_request::<32>(plan).err(),
        ] {
            assert_eq!(
                reason.map(ReaderError::reason),
                Some(ErrorReason::RequestEncoding(
                    RequestEncodingErrorReason::OutputTooLarge
                ))
            );
        }
        Ok(())
    })?;
    fixed_plan(RequestPlanProfile::Edition2Draft, true, |plan| {
        assert_eq!(DRAFT.len(), 259);
        assert_eq!(encode_device_request::<259>(plan)?.as_encoded(), DRAFT);
        assert_eq!(
            encode_device_request::<258>(plan)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::RequestEncoding(
                RequestEncodingErrorReason::OutputTooLarge
            ))
        );
        Ok(())
    })
}

#[test]
fn large_bounded_plan_encodes_without_truncating_long_identifiers() -> Result<(), ReaderError> {
    let doc = DocumentType::new(&"d".repeat(255))?;
    let names = (0..32)
        .map(|i| Namespace::new(&format!("{i:03}{}", "n".repeat(252))))
        .collect::<Result<Vec<_>, _>>()?;
    let ids = (0..8)
        .map(|i| ElementIdentifier::new(&format!("{i:03}{}", "e".repeat(252))))
        .collect::<Result<Vec<_>, _>>()?;
    let elements = ids
        .iter()
        .map(|id| RequestedElement::new(id, RetentionIntent::TransactionOnly))
        .collect::<Vec<_>>();
    let groups = names
        .iter()
        .map(|ns| RequestedNamespace::new(ns, &elements))
        .collect::<Result<Vec<_>, _>>()?;
    let documents = (0..4)
        .map(|_| DisclosureRequest::new(&doc, &groups))
        .collect::<Result<Vec<_>, _>>()?;
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, None)?;
    let encoded = encode_device_request::<1_048_576>(&plan)?;
    assert_eq!(plan.element_count(), 1024);
    assert!(encoded.as_encoded().len() > 262_144);
    assert!(encoded.as_encoded().len() < 1_048_576);
    assert!(
        encoded
            .as_encoded()
            .windows(doc.as_str().len())
            .any(|bytes| bytes == doc.as_str().as_bytes())
    );
    validate_iso_value::<1_048_576>(encoded.as_encoded(), IsoEncodingProfile::Edition2Draft)?;
    // Component borrowing must retain the large request's full byte budget,
    // rather than silently imposing the smaller MSO/attribute limits.
    assert!(
        encoded
            .items_request_bytes(DocumentRequestId::new(3))?
            .len()
            > 65_536
    );
    assert_eq!(encoded.device_request_info_bytes()?, None);
    let transcript = mdoc_core::UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../fuzz/seeds/session_setup/raw-qr"),
        mdoc_core::ProximityHandoverMethod::Qr,
        IsoEncodingProfile::Edition2Draft,
    )?;
    let auth = mdoc_core::encode_proximity_reader_authentication::<1_048_576>(
        &encoded,
        &transcript,
        mdoc_core::ReaderAuthenticationTarget::AllDocuments,
    )?;
    assert!(auth.as_encoded().len() > 262_144);
    assert_eq!(
        encode_device_request::<4096>(&plan)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::RequestEncoding(
            RequestEncodingErrorReason::OutputTooLarge
        ))
    );
    Ok(())
}

#[test]
fn unicode_and_unsorted_namespace_order_are_preserved() -> Result<(), ReaderError> {
    let doc = DocumentType::new("é")?;
    let second = Namespace::new("z")?;
    let first = Namespace::new("a")?;
    let id = ElementIdentifier::new("λ")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [
        RequestedNamespace::new(&second, &elements)?,
        RequestedNamespace::new(&first, &elements)?,
    ];
    let documents = [DisclosureRequest::new(&doc, &groups)?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Iso2021, &documents, None)?;
    let encoded = encode_device_request::<4096>(&plan)?;
    assert!(
        encoded
            .as_encoded()
            .windows(4)
            .any(|bytes| bytes == b"\x62\xce\xbb\xf4")
    );
    assert!(
        encoded
            .as_encoded()
            .windows(8)
            .any(|bytes| bytes == b"\x61z\xa1\x62\xce\xbb\xf4\x61")
    );
    assert!(
        encoded
            .as_encoded()
            .windows(3)
            .any(|bytes| bytes == b"\x62\xc3\xa9")
    );
    Ok(())
}

#[test]
fn multiple_use_cases_keep_alternatives_optional_flags_and_absent_hints() -> Result<(), ReaderError>
{
    let doc = DocumentType::new("d")?;
    let namespace = Namespace::new("n")?;
    let id = ElementIdentifier::new("i")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = [
        DisclosureRequest::new(&doc, &groups)?,
        DisclosureRequest::new(&doc, &groups)?,
    ];
    let first = [DocumentRequestId::new(1)];
    let second = [DocumentRequestId::new(0)];
    let alternatives = [DocumentSet::new(&first)?, DocumentSet::new(&second)?];
    let single = [DocumentSet::new(&second)?];
    let cases = [
        RequestUseCase::new(UseCaseRequirement::Optional, &alternatives, None)?,
        RequestUseCase::new(
            UseCaseRequirement::Mandatory,
            &single,
            Some(StandardPurposeHint::IdentityVerification),
        )?,
    ];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, Some(&cases))?;
    let encoded = encode_device_request::<4096>(&plan)?;
    let expected=b"\xa1\x68useCases\x82\xa2\x69mandatory\xf4\x6cdocumentSets\x82\x81\x01\x81\x00\xa3\x69mandatory\xf5\x6cdocumentSets\x81\x81\x00\x6cpurposeHints\xa1\x71org.iso.jtc1.sc17\x01";
    assert!(encoded.as_encoded().ends_with(expected));
    assert_eq!(plan.reference_count(), 3);
    assert_eq!(plan.wire_version(), "1.1");
    Ok(())
}

#[test]
fn maximum_plan_document_use_case_and_reference_counts_encode() -> Result<(), ReaderError> {
    let doc = DocumentType::new("d")?;
    let namespace = Namespace::new("n")?;
    let id = ElementIdentifier::new("i")?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [RequestedNamespace::new(&namespace, &elements)?];
    let documents = (0..16)
        .map(|_| DisclosureRequest::new(&doc, &groups))
        .collect::<Result<Vec<_>, _>>()?;
    let ids = (0..16).map(DocumentRequestId::new).collect::<Vec<_>>();
    let sets = [DocumentSet::new(&ids)?];
    let cases = (0..16)
        .map(|_| RequestUseCase::new(UseCaseRequirement::Mandatory, &sets, None))
        .collect::<Result<Vec<_>, _>>()?;
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &documents, Some(&cases))?;
    let encoded = encode_device_request::<65536>(&plan)?;
    assert_eq!(plan.reference_count(), 256);
    assert_eq!(plan.documents().len(), 16);
    assert_eq!(plan.use_cases().map(|cases| cases.len()), Some(16));
    validate_iso_value::<65536>(encoded.as_encoded(), IsoEncodingProfile::Edition2Draft)?;
    Ok(())
}
