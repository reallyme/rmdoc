// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use codec_cbor::general::{CborError, Item, Limits, Profile, validate_exact};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentSet, DocumentType,
    ElementIdentifier, ErrorReason, IsoEncodingProfile, Namespace,
    ProximityHandoverMethod as Method, ReaderAuthenticationErrorReason as Reason,
    ReaderAuthenticationTarget as Target, RequestPlanProfile, RequestUseCase, RequestedElement,
    RequestedNamespace, RetentionIntent, Tag24Bytes, UnverifiedProximityTranscript,
    UseCaseRequirement, encode_device_request, encode_proximity_reader_authentication,
};
fn c<T>(v: Result<T, CborError>) -> Result<T, InvariantError> {
    v.map_err(|_| InvariantReason::InvalidSchema.into())
}
fn field<'a>(item: &Item<'a>, name: &str) -> Result<Item<'a>, InvariantError> {
    let mut fields = c(item.children())?;
    while let Some(key) = fields.next() {
        let key = c(key)?;
        let value = c(fields.next().ok_or(InvariantReason::InvalidSchema)?)?;
        if c(key.frame().as_text())? == name {
            return Ok(value);
        }
    }
    Err(InvariantReason::BytePreservation.into())
}
fn children<'a>(item: &Item<'a>) -> Result<Vec<Item<'a>>, InvariantError> {
    c(item.children())?.map(c).collect()
}
/// Exercise exact reader payloads with synthetic plans and arbitrary transcripts.
/// The first byte selects profile, info, target/index and acquisition method;
/// remaining bytes are a raw SessionTranscript. Expected components are read
/// independently from the generated request through codec receipts, without
/// using the production request-component selectors to construct the oracle.
/// # Errors
/// Returns fixed byte, coverage, ownership or rejection invariant failures.
pub fn exercise_reader_authentication(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let Some((&flags, raw)) = input.split_first() else {
        return Ok(());
    };
    let draft = flags & 1 != 0;
    let profile = if draft {
        IsoEncodingProfile::Edition2Draft
    } else {
        IsoEncodingProfile::Iso2021
    };
    let plan_profile = if draft {
        RequestPlanProfile::Edition2Draft
    } else {
        RequestPlanProfile::Iso2021
    };
    let method = match (flags >> 5) % 3 {
        0 => Method::Qr,
        1 => Method::NfcStatic,
        _ => Method::NfcNegotiated,
    };
    let Ok(transcript) = UnverifiedProximityTranscript::parse::<4096>(raw, method, profile) else {
        return Ok(());
    };
    let dt = DocumentType::new("synthetic.document").map_err(|_| InvariantReason::InvalidSchema)?;
    let ns = Namespace::new("synthetic.namespace").map_err(|_| InvariantReason::InvalidSchema)?;
    let id =
        ElementIdentifier::new("synthetic.element").map_err(|_| InvariantReason::InvalidSchema)?;
    let elements = [RequestedElement::new(&id, RetentionIntent::TransactionOnly)];
    let groups =
        [RequestedNamespace::new(&ns, &elements).map_err(|_| InvariantReason::InvalidSchema)?];
    let count = if flags & 16 != 0 { 16 } else { 2 };
    let docs = (0..count)
        .map(|_| DisclosureRequest::new(&dt, &groups))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let ids = [DocumentRequestId::new(1), DocumentRequestId::new(0)];
    let sets = [DocumentSet::new(&ids).map_err(|_| InvariantReason::InvalidSchema)?];
    let cases = [
        RequestUseCase::new(UseCaseRequirement::Mandatory, &sets, None)
            .map_err(|_| InvariantReason::InvalidSchema)?,
    ];
    let info = draft && flags & 2 != 0;
    let plan = DeviceRequestPlan::new(plan_profile, &docs, info.then_some(&cases))
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let request =
        encode_device_request::<65536>(&plan).map_err(|_| InvariantReason::ProviderFailure)?;
    let index = if flags & 8 != 0 { u64::MAX } else { 1 };
    let target = if flags & 4 != 0 {
        Target::AllDocuments
    } else {
        Target::Document(DocumentRequestId::new(index))
    };
    let result = encode_proximity_reader_authentication::<65536>(&request, &transcript, target);
    if !draft && target == Target::AllDocuments {
        if result.err().map(|e| e.reason())
            != Some(ErrorReason::ReaderAuthentication(
                Reason::DraftFeatureNotAllowed,
            ))
        {
            return Err(InvariantReason::RejectionReason.into());
        }
        return Ok(());
    }
    if target == Target::Document(DocumentRequestId::new(u64::MAX)) {
        if result.err().map(|e| e.reason())
            != Some(ErrorReason::RequestPlan(
                mdoc_core::RequestPlanErrorReason::DocumentReferenceOutOfRange,
            ))
        {
            return Err(InvariantReason::RejectionReason.into());
        }
        return Ok(());
    }
    let result = result.map_err(|_| InvariantReason::ProviderFailure)?;
    if !core::ptr::eq(result.request(), &request)
        || !core::ptr::eq(result.transcript(), &transcript)
        || result.target() != target
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    let wrapper = Tag24Bytes::parse::<65536>(result.as_encoded())
        .map_err(|_| InvariantReason::InvalidSchema)?;
    wrapper
        .require_preferred_headers()
        .map_err(|_| InvariantReason::BytePreservation)?;
    let payload = mdoc_core::validate_iso_value::<65536>(wrapper.as_payload(), profile)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let parts = children(&payload)?;
    if parts
        .get(1)
        .ok_or(InvariantReason::InvalidSchema)?
        .frame()
        .received_bytes()
        != raw
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    let base = c(validate_exact(
        request.as_encoded(),
        Profile::preferred(),
        Limits::default(),
    ))?;
    let requests = children(&field(&base, "docRequests")?)?;
    let context = c(parts
        .first()
        .ok_or(InvariantReason::InvalidSchema)?
        .frame()
        .as_text())?;
    let content = parts.get(2).ok_or(InvariantReason::InvalidSchema)?;
    if target == Target::AllDocuments {
        if context != "ReaderAuthenticationAll"
            || parts.len() != 4
            || result.required_request_version() != "1.1"
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let actual = children(content)?;
        if actual.len() != requests.len() {
            return Err(InvariantReason::BytePreservation.into());
        }
        for (actual, expected) in actual.iter().zip(&requests) {
            if actual.frame().received_bytes()
                != field(expected, "itemsRequest")?.frame().received_bytes()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
        let actual = parts
            .get(3)
            .ok_or(InvariantReason::InvalidSchema)?
            .frame()
            .received_bytes();
        let expected = if info {
            field(&base, "deviceRequestInfo")?.frame().received_bytes()
        } else {
            b"\xf6"
        };
        if actual != expected {
            return Err(InvariantReason::BytePreservation.into());
        }
    } else {
        if context != "ReaderAuthentication"
            || parts.len() != 3
            || result.required_request_version() != plan.wire_version()
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let expected = field(
            requests.get(1).ok_or(InvariantReason::InvalidSchema)?,
            "itemsRequest",
        )?;
        if content.frame().received_bytes() != expected.frame().received_bytes() {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    Ok(())
}
