// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason as Reason, MAX_FUZZ_INPUT_BYTES};
use codec_cbor::general::Item;
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentRequestInfo,
    DocumentRequestOptions, DocumentSet, DocumentType, ElementIdentifier, ErrorReason,
    IsoEncodingProfile, Namespace, PurposeCode, PurposeHint, ReaderError, RequestExtension,
    RequestExtensions, RequestInfoErrorReason, RequestInformation, RequestPlanProfile,
    RequestUseCase, RequestedElement, RequestedIssuerIdentifier, RequestedNamespace,
    RetentionIntent, Tag24Bytes, UseCaseRequirement, encode_device_request_with_info,
    validate_iso_value,
};
const PREFIX_BYTES: usize = 10;
const MAX_BYTES: usize = 65_536;

fn field<'a>(item: &Item<'a>, key: &str) -> Result<Item<'a>, InvariantError> {
    let mut fields = item.children().map_err(|_| Reason::InvalidSchema)?;
    while let Some(label) = fields.next() {
        let label = label.map_err(|_| Reason::InvalidSchema)?;
        let value = fields
            .next()
            .ok_or(Reason::InvalidSchema)?
            .map_err(|_| Reason::InvalidSchema)?;
        if label.frame().as_text().map_err(|_| Reason::InvalidSchema)? == key {
            return Ok(value);
        }
    }
    Err(Reason::BytePreservation.into())
}

/// Exercise metadata profiles, exact raw Ext bytes, all hint integers and owners.
/// Synthetic framing uses flags, policy flags, eight integer bytes, then raw CBOR.
/// # Errors
/// Return fixed invariant failures, without retaining any triggering input.
pub fn exercise_request_information(data: &[u8]) -> Result<(), InvariantError> {
    if data.len() < PREFIX_BYTES || data.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let flags = data[0];
    let draft = flags & 1 != 0;
    let profile = if draft {
        RequestPlanProfile::Edition2Draft
    } else {
        RequestPlanProfile::Iso2021
    };
    let encoding = if draft {
        IsoEncodingProfile::Edition2Draft
    } else {
        IsoEncodingProfile::Iso2021
    };
    let value = data.get(PREFIX_BYTES..).ok_or(Reason::InvalidSchema)?;
    let entry = if value.is_empty() {
        None
    } else {
        let expected = validate_iso_value::<MAX_BYTES>(value, encoding);
        let result = RequestExtension::new("app", value, encoding);
        if expected.as_ref().err().map(|v| v.reason()) != result.as_ref().err().map(|v| v.reason())
        {
            return Err(Reason::RejectionReason.into());
        }
        match result {
            Ok(entry) => Some(entry),
            Err(_) => return Ok(()),
        }
    };
    let extensions =
        RequestExtensions::new(entry.as_slice(), encoding).map_err(|_| Reason::InvalidSchema)?;
    let doc = DocumentType::new("example.id").map_err(|_| Reason::InvalidSchema)?;
    let ns = Namespace::new("org.example").map_err(|_| Reason::InvalidSchema)?;
    let id = ElementIdentifier::new("age_over_18").map_err(|_| Reason::InvalidSchema)?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups = [RequestedNamespace::new(&ns, &elements).map_err(|_| Reason::InvalidSchema)?];
    let documents = [DisclosureRequest::new(&doc, &groups).map_err(|_| Reason::InvalidSchema)?];
    let integer_bytes: [u8; 8] = data
        .get(2..PREFIX_BYTES)
        .ok_or(Reason::InvalidSchema)?
        .try_into()
        .map_err(|_| Reason::InvalidSchema)?;
    let integer = u64::from_be_bytes(integer_bytes);
    let hints = [PurposeHint::custom(
        "org.example",
        if flags & 16 != 0 {
            PurposeCode::negative(integer)
        } else {
            PurposeCode::unsigned(integer)
        },
    )
    .map_err(|_| Reason::InvalidSchema)?];
    let ids = [DocumentRequestId::new(0)];
    let sets = [DocumentSet::new(&ids).map_err(|_| Reason::InvalidSchema)?];
    let cases =
        [
            RequestUseCase::new_with_purpose_hints(UseCaseRequirement::Mandatory, &sets, &hints)
                .map_err(|_| Reason::InvalidSchema)?,
        ];
    let has_cases = draft && flags & 4 != 0;
    let plan = DeviceRequestPlan::new(profile, &documents, has_cases.then_some(cases.as_slice()))
        .map_err(|_| Reason::InvalidSchema)?;
    let issuers =
        RequestedIssuerIdentifier::new(b"synthetic").map_err(|_| Reason::InvalidSchema)?;
    let issuers = [issuers];
    let has_known = data[1] & 7 != 0;
    let unique = (data[1] & 1 != 0).then_some(data[1] & 8 != 0);
    let maximum = (data[1] & 2 != 0).then_some(integer);
    let options = DocumentRequestOptions {
        issuer_identifiers: (data[1] & 4 != 0).then_some(issuers.as_slice()),
        unique_document_set_required: unique,
        maximum_response_size: maximum,
        extensions: entry.as_ref().map(|_| &extensions),
        ..DocumentRequestOptions::default()
    };
    let metadata = DocumentRequestInfo::new(&plan, DocumentRequestId::new(0), options);
    let expected = if !draft && has_known {
        Some(RequestInfoErrorReason::DraftProfileRequired)
    } else if draft && !has_known && entry.is_none() {
        Some(RequestInfoErrorReason::EmptyDocumentInfo)
    } else {
        None
    };
    if metadata.as_ref().err().map(|v| v.reason()) != expected.map(ErrorReason::RequestInfo) {
        return Err(Reason::RejectionReason.into());
    }
    let metadata = match metadata {
        Ok(v) => [v],
        Err(_) => return Ok(()),
    };
    let device = flags & 2 != 0;
    let information = RequestInformation::new(&plan, &metadata, device.then_some(&extensions));
    let expected = if device && !draft {
        Some(RequestInfoErrorReason::DraftProfileRequired)
    } else if device && entry.is_none() && !has_cases {
        Some(RequestInfoErrorReason::EmptyDeviceInfo)
    } else {
        None
    };
    if information.as_ref().err().map(|v| v.reason()) != expected.map(ErrorReason::RequestInfo) {
        return Err(Reason::RejectionReason.into());
    }
    let info = match information {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let encoded =
        encode_device_request_with_info::<MAX_BYTES>(&info).map_err(|_| Reason::InvalidSchema)?;
    if !core::ptr::eq(encoded.plan(), &plan)
        || !encoded
            .information()
            .is_some_and(|v| core::ptr::eq(v, &info))
        || encoded.wire_version() != if device || has_cases { "1.1" } else { "1.0" }
    {
        return Err(Reason::BytePreservation.into());
    }
    let items = encoded
        .items_request_bytes(DocumentRequestId::new(0))
        .map_err(|_| Reason::InvalidSchema)?;
    let wrapper = Tag24Bytes::parse::<MAX_BYTES>(items).map_err(|_| Reason::InvalidSchema)?;
    let item = validate_iso_value::<MAX_BYTES>(wrapper.as_payload(), encoding)
        .map_err(|_| Reason::InvalidSchema)?;
    let metadata = field(&item, "requestInfo")?;
    if let Some(entry) = &entry
        && field(&metadata, "app")?.frame().received_bytes() != entry.as_encoded()
    {
        return Err(Reason::BytePreservation.into());
    }
    if let Some(unique) = unique {
        let expected: &[u8] = if unique { b"\xf5" } else { b"\xf4" };
        if field(&metadata, "uniqueDocSetRequired")?
            .frame()
            .received_bytes()
            != expected
        {
            return Err(Reason::BytePreservation.into());
        }
    }
    if let Some(maximum) = maximum
        && field(&metadata, "maximumResponseSize")?
            .frame()
            .header()
            .argument()
            != Some(maximum)
    {
        return Err(Reason::BytePreservation.into());
    }
    if device || has_cases {
        let bytes = encoded
            .device_request_info_bytes()
            .map_err(|_| Reason::InvalidSchema)?
            .ok_or(Reason::BytePreservation)?;
        let wrapper = Tag24Bytes::parse::<MAX_BYTES>(bytes).map_err(|_| Reason::InvalidSchema)?;
        let device_info = validate_iso_value::<MAX_BYTES>(wrapper.as_payload(), encoding)
            .map_err(|_| Reason::InvalidSchema)?;
        if device
            && let Some(entry) = &entry
            && field(&device_info, "app")?.frame().received_bytes() != entry.as_encoded()
        {
            return Err(Reason::BytePreservation.into());
        }
        if has_cases {
            let cases = field(&device_info, "useCases")?;
            let case = cases
                .children()
                .map_err(|_| Reason::InvalidSchema)?
                .next()
                .ok_or(Reason::InvalidSchema)?
                .map_err(|_| Reason::InvalidSchema)?;
            let hints = field(&case, "purposeHints")?;
            let code = field(&hints, "org.example")?;
            let major = if flags & 16 != 0 {
                codec_cbor::general::MajorType::Negative
            } else {
                codec_cbor::general::MajorType::Unsigned
            };
            if code.frame().header().major_type() != major
                || code.frame().header().argument() != Some(integer)
            {
                return Err(Reason::BytePreservation.into());
            }
        }
    }
    // Equal request bytes do not authorize metadata from a replacement plan.
    let other = DeviceRequestPlan::new(profile, &documents, has_cases.then_some(cases.as_slice()))
        .map_err(|_| Reason::InvalidSchema)?;
    if RequestInformation::new(&other, info.documents(), None)
        .err()
        .map(ReaderError::reason)
        != Some(ErrorReason::RequestInfo(
            RequestInfoErrorReason::ContextMismatch,
        ))
    {
        return Err(Reason::RejectionReason.into());
    }
    Ok(())
}
