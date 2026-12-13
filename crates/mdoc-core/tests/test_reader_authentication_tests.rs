// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact signing coverage, source ownership, profile and local budget checks.
#[path = "support/create_reader_authentication.rs"]
mod support;
use codec_cbor::general::{Item, Limits, Profile, validate_exact};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentType, ElementIdentifier,
    EncodedReaderAuthentication, ErrorReason, IsoEncodingProfile, Namespace,
    ProximityHandoverMethod as Method, ReaderAuthenticationErrorReason as Reason,
    ReaderAuthenticationTarget as Target, ReaderError, RequestPlanErrorReason,
    RequestPlanProfile as PlanProfile, RequestedElement, RequestedNamespace, RetentionIntent,
    Tag24Bytes, UnverifiedProximityTranscript, encode_device_request,
    encode_proximity_reader_authentication, validate_iso_value,
};
use support::with_plan;
const RAW: &[u8] = include_bytes!("../../../fuzz/seeds/session_setup/raw-qr");
const DOCUMENT: &[u8] = include_bytes!("../../../vectors/reader-authentication/document.cbor");
const ALL: &[u8] = include_bytes!("../../../vectors/reader-authentication/all-no-info.cbor");
static_assertions::assert_impl_all!(EncodedReaderAuthentication<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(EncodedReaderAuthentication<'static>:Clone,Copy,core::fmt::Display);

fn profile(value: PlanProfile) -> IsoEncodingProfile {
    match value {
        PlanProfile::Iso2021 => IsoEncodingProfile::Iso2021,
        PlanProfile::Edition2Draft => IsoEncodingProfile::Edition2Draft,
    }
}
fn fields<'a>(bytes: &'a [u8]) -> Result<Vec<Item<'a>>, ReaderError> {
    let wrapper = Tag24Bytes::parse::<1_048_576>(bytes)?;
    let item = validate_iso_value::<1_048_576>(wrapper.as_payload(), IsoEncodingProfile::Iso2021)?;
    item.children()
        .map_err(|_| ErrorReason::InvalidByteRange)?
        .map(|v| v.map_err(|_| ErrorReason::InvalidByteRange.into()))
        .collect()
}
fn failure(value: Option<ReaderError>, reason: Reason) {
    assert_eq!(
        value.map(ReaderError::reason),
        Some(ErrorReason::ReaderAuthentication(reason))
    );
}
#[test]
fn fixed_document_vector_matches_both_profiles_and_retains_actual_objects()
-> Result<(), ReaderError> {
    for selected in [PlanProfile::Iso2021, PlanProfile::Edition2Draft] {
        with_plan(selected, 1, false, |plan| {
            let request = encode_device_request::<4096>(plan)?;
            let transcript =
                UnverifiedProximityTranscript::parse::<4096>(RAW, Method::Qr, profile(selected))?;
            let target = Target::Document(DocumentRequestId::new(0));
            let result =
                encode_proximity_reader_authentication::<4096>(&request, &transcript, target)?;
            assert_eq!(result.as_encoded(), DOCUMENT);
            assert!(core::ptr::eq(result.request(), &request));
            assert!(core::ptr::eq(result.transcript(), &transcript));
            assert_eq!(result.target(), target);
            assert_eq!(result.required_request_version(), "1.0");
            assert_eq!(
                format!("{result:?}"),
                "EncodedReaderAuthentication(REDACTED)"
            );
            let parts = fields(result.as_encoded())?;
            assert_eq!(parts[1].frame().received_bytes(), RAW);
            assert_eq!(
                parts[2].frame().received_bytes(),
                request.items_request_bytes(DocumentRequestId::new(0))?
            );
            assert_eq!(request.device_request_info_bytes()?, None);
            Ok(())
        })?;
    }
    Ok(())
}
#[test]
fn draft_whole_request_binds_null_info_and_requires_version_1_1() -> Result<(), ReaderError> {
    with_plan(PlanProfile::Edition2Draft, 1, false, |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            RAW,
            Method::Qr,
            IsoEncodingProfile::Edition2Draft,
        )?;
        let result = encode_proximity_reader_authentication::<4096>(
            &request,
            &transcript,
            Target::AllDocuments,
        )?;
        assert_eq!(result.as_encoded(), ALL);
        assert_eq!(plan.wire_version(), "1.0");
        assert_eq!(result.required_request_version(), "1.1");
        assert_eq!(
            fields(result.as_encoded())?[3].frame().received_bytes(),
            b"\xf6"
        );
        Ok(())
    })
}
#[test]
fn draft_info_is_exact_and_is_only_covered_by_whole_request_form() -> Result<(), ReaderError> {
    with_plan(PlanProfile::Edition2Draft, 2, true, |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            RAW,
            Method::Qr,
            IsoEncodingProfile::Edition2Draft,
        )?;
        let all = encode_proximity_reader_authentication::<4096>(
            &request,
            &transcript,
            Target::AllDocuments,
        )?;
        let parts = fields(all.as_encoded())?;
        assert_eq!(
            Some(parts[3].frame().received_bytes()),
            request.device_request_info_bytes()?
        );
        let docs = parts[2]
            .children()
            .map_err(|_| ErrorReason::InvalidByteRange)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ErrorReason::InvalidByteRange)?;
        assert_eq!(docs.len(), 2);
        for (index, item) in docs.iter().enumerate() {
            let index = u64::try_from(index).map_err(|_| ErrorReason::LengthOverflow)?;
            assert_eq!(
                item.frame().received_bytes(),
                request.items_request_bytes(DocumentRequestId::new(index))?
            );
        }
        let one = encode_proximity_reader_authentication::<4096>(
            &request,
            &transcript,
            Target::Document(DocumentRequestId::new(1)),
        )?;
        assert_eq!(one.as_encoded(), DOCUMENT);
        assert_eq!(one.required_request_version(), "1.1");
        Ok(())
    })
}
#[test]
fn equal_document_types_with_different_retention_keep_order_and_indices() -> Result<(), ReaderError>
{
    let doc = DocumentType::new("é")?;
    let ns = Namespace::new("n")?;
    let id = ElementIdentifier::new("λ")?;
    let first = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let second = [RequestedElement::new(&id, RetentionIntent::IntendToRetain)];
    let first = [RequestedNamespace::new(&ns, &first)?];
    let second = [RequestedNamespace::new(&ns, &second)?];
    let docs = [
        DisclosureRequest::new(&doc, &first)?,
        DisclosureRequest::new(&doc, &second)?,
    ];
    let plan = DeviceRequestPlan::new(PlanProfile::Edition2Draft, &docs, None)?;
    let request = encode_device_request::<4096>(&plan)?;
    let transcript = UnverifiedProximityTranscript::parse::<4096>(
        RAW,
        Method::Qr,
        IsoEncodingProfile::Edition2Draft,
    )?;
    let zero = request.items_request_bytes(DocumentRequestId::new(0))?;
    let one = request.items_request_bytes(DocumentRequestId::new(1))?;
    assert_ne!(zero, one);
    assert_eq!(zero.last(), Some(&0xf4));
    assert_eq!(one.last(), Some(&0xf5));
    let all = encode_proximity_reader_authentication::<4096>(
        &request,
        &transcript,
        Target::AllDocuments,
    )?;
    let parts = fields(all.as_encoded())?;
    let elements = parts[2]
        .children()
        .map_err(|_| ErrorReason::InvalidByteRange)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ErrorReason::InvalidByteRange)?;
    assert_eq!(elements[0].frame().received_bytes(), zero);
    assert_eq!(elements[1].frame().received_bytes(), one);
    for (index, expected) in [(0, zero), (1, one)] {
        let payload = encode_proximity_reader_authentication::<4096>(
            &request,
            &transcript,
            Target::Document(DocumentRequestId::new(index)),
        )?;
        assert_eq!(
            fields(payload.as_encoded())?[2].frame().received_bytes(),
            expected
        );
    }
    Ok(())
}
#[test]
fn profile_mismatches_draft_gate_and_indices_are_stable_failures() -> Result<(), ReaderError> {
    for selected in [PlanProfile::Iso2021, PlanProfile::Edition2Draft] {
        with_plan(selected, 1, false, |plan| {
            let request = encode_device_request::<4096>(plan)?;
            let mismatched = if selected == PlanProfile::Iso2021 {
                IsoEncodingProfile::Edition2Draft
            } else {
                IsoEncodingProfile::Iso2021
            };
            let wrong = UnverifiedProximityTranscript::parse::<4096>(RAW, Method::Qr, mismatched)?;
            failure(
                encode_proximity_reader_authentication::<4096>(
                    &request,
                    &wrong,
                    Target::Document(DocumentRequestId::new(0)),
                )
                .err(),
                Reason::ProfileMismatch,
            );
            let transcript =
                UnverifiedProximityTranscript::parse::<4096>(RAW, Method::Qr, profile(selected))?;
            if selected == PlanProfile::Iso2021 {
                failure(
                    encode_proximity_reader_authentication::<4096>(
                        &request,
                        &transcript,
                        Target::AllDocuments,
                    )
                    .err(),
                    Reason::DraftFeatureNotAllowed,
                );
            }
            for index in [1, u64::MAX] {
                let expected = Some(ErrorReason::RequestPlan(
                    RequestPlanErrorReason::DocumentReferenceOutOfRange,
                ));
                assert_eq!(
                    request
                        .items_request_bytes(DocumentRequestId::new(index))
                        .err()
                        .map(ReaderError::reason),
                    expected
                );
                assert_eq!(
                    encode_proximity_reader_authentication::<4096>(
                        &request,
                        &transcript,
                        Target::Document(DocumentRequestId::new(index))
                    )
                    .err()
                    .map(ReaderError::reason),
                    expected
                );
            }
            Ok(())
        })?;
    }
    Ok(())
}
#[test]
fn exact_and_short_caps_are_enforced_for_document_and_all_payloads() -> Result<(), ReaderError> {
    with_plan(PlanProfile::Edition2Draft, 1, false, |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            RAW,
            Method::Qr,
            IsoEncodingProfile::Edition2Draft,
        )?;
        let target = Target::Document(DocumentRequestId::new(0));
        assert_eq!(
            encode_proximity_reader_authentication::<{ DOCUMENT.len() }>(
                &request,
                &transcript,
                target
            )?
            .as_encoded(),
            DOCUMENT
        );
        failure(
            encode_proximity_reader_authentication::<{ DOCUMENT.len() - 1 }>(
                &request,
                &transcript,
                target,
            )
            .err(),
            Reason::OutputTooLarge,
        );
        assert_eq!(
            encode_proximity_reader_authentication::<{ ALL.len() }>(
                &request,
                &transcript,
                Target::AllDocuments
            )?
            .as_encoded(),
            ALL
        );
        failure(
            encode_proximity_reader_authentication::<{ ALL.len() - 1 }>(
                &request,
                &transcript,
                Target::AllDocuments,
            )
            .err(),
            Reason::OutputTooLarge,
        );
        failure(
            encode_proximity_reader_authentication::<0>(&request, &transcript, target).err(),
            Reason::OutputTooLarge,
        );
        failure(
            encode_proximity_reader_authentication::<1>(
                &request,
                &transcript,
                Target::AllDocuments,
            )
            .err(),
            Reason::OutputTooLarge,
        );
        Ok(())
    })
}
#[test]
fn wider_2021_transcript_tags_are_preserved_and_draft_rejects_them() -> Result<(), ReaderError> {
    let mut wide = zeroize::Zeroizing::new(vec![0x83, 0xd9, 0, 0x18]);
    wide.extend_from_slice(&RAW[3..]);
    assert!(
        UnverifiedProximityTranscript::parse::<4096>(
            &wide,
            Method::Qr,
            IsoEncodingProfile::Edition2Draft
        )
        .is_err()
    );
    with_plan(PlanProfile::Iso2021, 1, false, |plan| {
        let request = encode_device_request::<4096>(plan)?;
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            &wide,
            Method::Qr,
            IsoEncodingProfile::Iso2021,
        )?;
        let result = encode_proximity_reader_authentication::<4096>(
            &request,
            &transcript,
            Target::Document(DocumentRequestId::new(0)),
        )?;
        assert_eq!(
            fields(result.as_encoded())?[1].frame().received_bytes(),
            wide.as_slice()
        );
        assert_ne!(result.as_encoded(), DOCUMENT);
        Ok(())
    })
}
#[test]
fn all_proximity_handover_methods_and_maximum_document_count_work() -> Result<(), ReaderError> {
    for (raw, method) in [
        (RAW, Method::Qr),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/raw-static").as_slice(),
            Method::NfcStatic,
        ),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/raw-negotiated").as_slice(),
            Method::NfcNegotiated,
        ),
    ] {
        with_plan(PlanProfile::Edition2Draft, 16, true, |plan| {
            let request = encode_device_request::<65536>(plan)?;
            let transcript = UnverifiedProximityTranscript::parse::<4096>(
                raw,
                method,
                IsoEncodingProfile::Edition2Draft,
            )?;
            let result = encode_proximity_reader_authentication::<65536>(
                &request,
                &transcript,
                Target::AllDocuments,
            )?;
            let parts = fields(result.as_encoded())?;
            assert_eq!(parts[1].frame().received_bytes(), raw);
            assert_eq!(parts[2].frame().header().argument(), Some(16));
            assert!(
                validate_exact(result.as_encoded(), Profile::preferred(), Limits::default())
                    .is_ok()
            );
            Ok(())
        })?;
    }
    Ok(())
}
