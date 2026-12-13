// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixed independently specified wire vectors and exact authentication coverage.
#[path = "support/create_request_information.rs"]
mod support;
use codec_cbor::general::Item;
use mdoc_core::{
    DocumentElementAlternatives, DocumentRequestId as Id, DocumentRequestInfo,
    DocumentRequestOptions, DocumentSet, ElementAlternativeRule, ElementAlternativeSet,
    ElementIdentifier, ElementReference, ErrorReason, IsoEncodingProfile as Encoding, Namespace,
    ProximityHandoverMethod, PurposeCode, PurposeHint, ReaderAuthenticationTarget as Target,
    ReaderError, RequestEncodingErrorReason, RequestExtension, RequestExtensions,
    RequestInfoErrorReason as Reason, RequestInformation, RequestPlanProfile as Profile,
    RequestUseCase, RequestedIssuerIdentifier, StandardPurposeHint, Tag24Bytes,
    UnverifiedProximityTranscript, UseCaseRequirement, WireErrorReason,
    encode_device_request_with_info, encode_proximity_reader_authentication, validate_iso_value,
};
use support::with_plan;
const EMPTY: &[u8] = include_bytes!("../../../vectors/requests/metadata-2021-empty.cbor");
const DRAFT: &[u8] = include_bytes!("../../../vectors/requests/metadata-draft.cbor");
const DEVICE: &[u8] = include_bytes!("../../../vectors/requests/metadata-device-extension.cbor");
const PURPOSE: &[u8] = include_bytes!("../../../vectors/requests/metadata-custom-purpose.cbor");
const TRANSCRIPT: &[u8] = include_bytes!("../../../fuzz/seeds/session_setup/raw-qr");

static_assertions::assert_impl_all!(RequestInformation<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_impl_all!(DocumentRequestInfo<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_impl_all!(RequestExtension<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_impl_all!(RequestedIssuerIdentifier<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_impl_all!(PurposeHint<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(RequestInformation<'static>:Clone,Copy,core::fmt::Display);
static_assertions::assert_not_impl_any!(DocumentRequestInfo<'static>:Clone,Copy,core::fmt::Display);
static_assertions::assert_not_impl_any!(PurposeCode:Clone,Copy,core::fmt::Display);

fn field<'a>(item: &Item<'a>, key: &str) -> Result<Item<'a>, ReaderError> {
    let mut entries = item.children().map_err(|_| ErrorReason::InvalidByteRange)?;
    while let Some(label) = entries.next() {
        let label = label.map_err(|_| ErrorReason::InvalidByteRange)?;
        let value = entries
            .next()
            .ok_or(ErrorReason::InvalidByteRange)?
            .map_err(|_| ErrorReason::InvalidByteRange)?;
        if label
            .frame()
            .as_text()
            .map_err(|_| ErrorReason::InvalidByteRange)?
            == key
        {
            return Ok(value);
        }
    }
    Err(ErrorReason::InvalidByteRange.into())
}
fn children<'a>(item: &Item<'a>) -> Result<Vec<Item<'a>>, ReaderError> {
    item.children()
        .map_err(|_| ErrorReason::InvalidByteRange)?
        .map(|v| v.map_err(|_| ErrorReason::InvalidByteRange.into()))
        .collect()
}
fn failure<T>(result: Result<T, ReaderError>, expected: Reason) {
    assert_eq!(
        result.err().map(ReaderError::reason),
        Some(ErrorReason::RequestInfo(expected))
    );
}

#[test]
fn explicit_empty_2021_map_has_exact_fixed_bytes_and_output_budget() -> Result<(), ReaderError> {
    with_plan(Profile::Iso2021, 1, |plan| {
        let docs = [DocumentRequestInfo::new(
            plan,
            Id::new(0),
            DocumentRequestOptions::default(),
        )?];
        let info = RequestInformation::new(plan, &docs, None)?;
        let encoded = encode_device_request_with_info::<115>(&info)?;
        assert_eq!(encoded.as_encoded(), EMPTY);
        assert!(core::ptr::eq(
            encoded.information().ok_or(ErrorReason::InvalidByteRange)?,
            &info
        ));
        assert_eq!(encoded.wire_version(), "1.0");
        for error in [
            encode_device_request_with_info::<114>(&info).err(),
            encode_device_request_with_info::<0>(&info).err(),
        ] {
            assert_eq!(
                error.map(ReaderError::reason),
                Some(ErrorReason::RequestEncoding(
                    RequestEncodingErrorReason::OutputTooLarge
                ))
            );
        }
        let wrapper = Tag24Bytes::parse::<4096>(encoded.items_request_bytes(Id::new(0))?)?;
        let items = validate_iso_value::<4096>(wrapper.as_payload(), Encoding::Iso2021)?;
        assert_eq!(
            field(&items, "requestInfo")?.frame().received_bytes(),
            b"\xa0"
        );
        Ok(())
    })
}

#[test]
fn draft_document_fields_preserve_false_zero_filters_and_alternative_preference()
-> Result<(), ReaderError> {
    with_plan(Profile::Edition2Draft, 1, |plan| {
        let ns = Namespace::new("org.example")?;
        let source_id = ElementIdentifier::new("age_over_18")?;
        let age = ElementIdentifier::new("age_in_years")?;
        let birth = ElementIdentifier::new("birth_date")?;
        let source = ElementReference::new(&ns, &source_id);
        let first = [ElementReference::new(&ns, &age)];
        let second = [ElementReference::new(&ns, &birth)];
        let sets = [
            ElementAlternativeSet::new(&first)?,
            ElementAlternativeSet::new(&second)?,
        ];
        let rules = [ElementAlternativeRule::new(
            plan.document(Id::new(0))?,
            &source,
            &sets,
        )?];
        let alternatives = DocumentElementAlternatives::new(plan, Id::new(0), &rules)?;
        let issuers = [
            RequestedIssuerIdentifier::new(b"ab")?,
            RequestedIssuerIdentifier::new(b"cd")?,
        ];
        let entries = [RequestExtension::new(
            "app",
            b"\xf5",
            Encoding::Edition2Draft,
        )?];
        let extensions = RequestExtensions::new(&entries, Encoding::Edition2Draft)?;
        let docs = [DocumentRequestInfo::new(
            plan,
            Id::new(0),
            DocumentRequestOptions {
                alternatives: Some(&alternatives),
                issuer_identifiers: Some(&issuers),
                unique_document_set_required: Some(false),
                maximum_response_size: Some(0),
                extensions: Some(&extensions),
            },
        )?];
        let info = RequestInformation::new(plan, &docs, None)?;
        let encoded = encode_device_request_with_info::<333>(&info)?;
        assert_eq!(encoded.as_encoded(), DRAFT);
        assert_eq!(encoded.wire_version(), "1.0");
        assert_eq!(encoded.device_request_info_bytes()?, None);
        assert!(!rules[0].retention().intends_to_retain());
        let wrapper = Tag24Bytes::parse::<4096>(encoded.items_request_bytes(Id::new(0))?)?;
        let items = validate_iso_value::<4096>(wrapper.as_payload(), Encoding::Edition2Draft)?;
        let metadata = field(&items, "requestInfo")?;
        assert_eq!(
            field(&metadata, "uniqueDocSetRequired")?
                .frame()
                .received_bytes(),
            b"\xf4"
        );
        assert_eq!(
            field(&metadata, "maximumResponseSize")?
                .frame()
                .received_bytes(),
            b"\x00"
        );
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            TRANSCRIPT,
            ProximityHandoverMethod::Qr,
            Encoding::Edition2Draft,
        )?;
        let authentication = encode_proximity_reader_authentication::<4096>(
            &encoded,
            &transcript,
            Target::Document(Id::new(0)),
        )?;
        let auth_wrapper = Tag24Bytes::parse::<4096>(authentication.as_encoded())?;
        let auth = validate_iso_value::<4096>(auth_wrapper.as_payload(), Encoding::Edition2Draft)?;
        assert_eq!(
            children(&auth)?[2].frame().received_bytes(),
            encoded.items_request_bytes(Id::new(0))?
        );
        assert_eq!(authentication.required_request_version(), "1.0");
        Ok(())
    })
}

#[test]
fn device_extension_without_use_cases_selects_actual_version_and_all_authentication()
-> Result<(), ReaderError> {
    with_plan(Profile::Edition2Draft, 1, |plan| {
        let entries = [RequestExtension::new(
            "app",
            b"\xf5",
            Encoding::Edition2Draft,
        )?];
        let extensions = RequestExtensions::new(&entries, Encoding::Edition2Draft)?;
        let info = RequestInformation::new(plan, &[], Some(&extensions))?;
        let encoded = encode_device_request_with_info::<129>(&info)?;
        assert_eq!(encoded.as_encoded(), DEVICE);
        assert_eq!(plan.wire_version(), "1.0");
        assert_eq!(encoded.wire_version(), "1.1");
        let transcript = UnverifiedProximityTranscript::parse::<4096>(
            TRANSCRIPT,
            ProximityHandoverMethod::Qr,
            Encoding::Edition2Draft,
        )?;
        for target in [Target::Document(Id::new(0)), Target::AllDocuments] {
            let authentication =
                encode_proximity_reader_authentication::<4096>(&encoded, &transcript, target)?;
            assert_eq!(authentication.required_request_version(), "1.1");
            assert!(core::ptr::eq(authentication.request(), &encoded));
            if target == Target::AllDocuments {
                let wrapper = Tag24Bytes::parse::<4096>(authentication.as_encoded())?;
                let auth =
                    validate_iso_value::<4096>(wrapper.as_payload(), Encoding::Edition2Draft)?;
                assert_eq!(
                    children(&auth)?[3].frame().received_bytes(),
                    encoded
                        .device_request_info_bytes()?
                        .ok_or(ErrorReason::InvalidByteRange)?
                );
            }
        }
        Ok(())
    })
}

#[test]
fn full_cbor_integer_purpose_map_matches_fixed_bytes() -> Result<(), ReaderError> {
    with_plan(Profile::Edition2Draft, 1, |base| {
        let ids = [Id::new(0)];
        let sets = [DocumentSet::new(&ids)?];
        let hints = [
            PurposeHint::standard(StandardPurposeHint::AgeVerification),
            PurposeHint::custom("org.example.unsigned", PurposeCode::unsigned(u64::MAX))?,
            PurposeHint::custom("org.example.negative", PurposeCode::negative(u64::MAX))?,
        ];
        let cases = [RequestUseCase::new_with_purpose_hints(
            UseCaseRequirement::Mandatory,
            &sets,
            &hints,
        )?];
        let plan =
            mdoc_core::DeviceRequestPlan::new(base.profile(), base.documents(), Some(&cases))?;
        let info = RequestInformation::new(&plan, &[], None)?;
        assert_eq!(
            encode_device_request_with_info::<256>(&info)?.as_encoded(),
            PURPOSE
        );
        let views = cases[0].purpose_hints().collect::<Vec<_>>();
        assert_eq!(views[0].controller(), "org.iso.jtc1.sc17");
        assert_eq!(views[0].cbor_argument(), 3);
        assert!(!views[1].is_negative());
        assert!(views[2].is_negative());
        assert_eq!(views[1].cbor_argument(), u64::MAX);
        assert_eq!(views[2].cbor_argument(), u64::MAX);
        let empty_extensions = RequestExtensions::new(&[], Encoding::Edition2Draft)?;
        let same = RequestInformation::new(&plan, &[], Some(&empty_extensions))?;
        assert_eq!(
            encode_device_request_with_info::<256>(&same)?.as_encoded(),
            PURPOSE
        );
        Ok(())
    })
}

#[test]
fn custom_purpose_map_has_precise_duplicate_empty_and_controller_limits() -> Result<(), ReaderError>
{
    let ids = [Id::new(0)];
    let sets = [DocumentSet::new(&ids)?];
    failure(
        RequestUseCase::new_with_purpose_hints(UseCaseRequirement::Mandatory, &sets, &[]),
        Reason::EmptyPurposeHints,
    );
    let duplicates = [
        PurposeHint::custom("app", PurposeCode::unsigned(0))?,
        PurposeHint::custom("app", PurposeCode::negative(0))?,
    ];
    failure(
        RequestUseCase::new_with_purpose_hints(UseCaseRequirement::Mandatory, &sets, &duplicates),
        Reason::DuplicatePurposeController,
    );
    failure(
        PurposeHint::custom("org.iso.jtc1.sc17", PurposeCode::unsigned(4)),
        Reason::ReservedPurposeController,
    );
    failure(
        PurposeHint::custom("", PurposeCode::unsigned(0)),
        Reason::PurposeControllerLength,
    );
    failure(
        PurposeHint::custom(&"é".repeat(129), PurposeCode::unsigned(0)),
        Reason::PurposeControllerLength,
    );
    PurposeHint::custom(&"é".repeat(128), PurposeCode::unsigned(0))?;
    let controllers = (0..17)
        .map(|v| format!("controller{v}"))
        .collect::<Vec<_>>();
    let hints = controllers
        .iter()
        .map(|v| PurposeHint::custom(v, PurposeCode::unsigned(0)))
        .collect::<Result<Vec<_>, _>>()?;
    RequestUseCase::new_with_purpose_hints(UseCaseRequirement::Optional, &sets, &hints[..16])?;
    failure(
        RequestUseCase::new_with_purpose_hints(UseCaseRequirement::Optional, &sets, &hints),
        Reason::ResourceLimit,
    );
    Ok(())
}

#[test]
fn valid_2021_wide_tag_and_float_extensions_are_preserved_without_normalizing()
-> Result<(), ReaderError> {
    with_plan(Profile::Iso2021, 1, |plan| {
        for value in [b"\xd9\x00\x18\x41\x00".as_slice(), b"\xfa\x3f\xc0\x00\x00"] {
            let entries = [RequestExtension::new("app", value, Encoding::Iso2021)?];
            let extensions = RequestExtensions::new(&entries, Encoding::Iso2021)?;
            let docs = [DocumentRequestInfo::new(
                plan,
                Id::new(0),
                DocumentRequestOptions {
                    extensions: Some(&extensions),
                    ..DocumentRequestOptions::default()
                },
            )?];
            let info = RequestInformation::new(plan, &docs, None)?;
            let encoded = encode_device_request_with_info::<4096>(&info)?;
            let wrapper = Tag24Bytes::parse::<4096>(encoded.items_request_bytes(Id::new(0))?)?;
            let items = validate_iso_value::<4096>(wrapper.as_payload(), Encoding::Iso2021)?;
            assert_eq!(
                field(&field(&items, "requestInfo")?, "app")?
                    .frame()
                    .received_bytes(),
                value
            );
            assert_eq!(
                RequestExtension::new("app", value, Encoding::Edition2Draft)
                    .err()
                    .map(ReaderError::reason),
                Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
            );
        }
        for profile in [Encoding::Iso2021, Encoding::Edition2Draft] {
            assert_eq!(
                RequestExtension::new("app", b"\x58\x01\x00", profile)
                    .err()
                    .map(ReaderError::reason),
                Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
            );
            assert_eq!(
                RequestExtension::new("app", b"\xa2\x61x\x00\x61x\x01", profile)
                    .err()
                    .map(ReaderError::reason),
                Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
            );
        }
        Ok(())
    })
}

#[test]
fn debug_redacts_all_metadata_and_private_fields_are_not_copyable() -> Result<(), ReaderError> {
    with_plan(Profile::Edition2Draft, 1, |plan| {
        let entries = [RequestExtension::new(
            "private.controller",
            b"\x66SECRET",
            Encoding::Edition2Draft,
        )?];
        let extensions = RequestExtensions::new(&entries, Encoding::Edition2Draft)?;
        let issuers = [RequestedIssuerIdentifier::new(b"PRIVATE")?];
        let docs = [DocumentRequestInfo::new(
            plan,
            Id::new(0),
            DocumentRequestOptions {
                issuer_identifiers: Some(&issuers),
                extensions: Some(&extensions),
                ..DocumentRequestOptions::default()
            },
        )?];
        let info = RequestInformation::new(plan, &docs, Some(&extensions))?;
        let hint = PurposeHint::custom("private.controller", PurposeCode::negative(77))?;
        assert_eq!(format!("{info:?}"), "RequestInformation(REDACTED)");
        assert_eq!(format!("{:?}", docs[0]), "DocumentRequestInfo(REDACTED)");
        assert_eq!(format!("{:?}", entries[0]), "RequestExtension(REDACTED)");
        assert_eq!(format!("{extensions:?}"), "RequestExtensions(REDACTED)");
        assert_eq!(
            format!("{:?}", issuers[0]),
            "RequestedIssuerIdentifier(REDACTED)"
        );
        assert_eq!(format!("{hint:?}"), "PurposeHint(REDACTED)");
        Ok(())
    })
}
