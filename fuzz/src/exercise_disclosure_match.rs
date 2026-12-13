// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason as Reason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DeviceRequestPlan, DisclosureMatchErrorReason, DisclosureOrigin, DisclosureRequest,
    DocumentElementAlternatives, DocumentRequestId, DocumentRequestInfo, DocumentRequestOptions,
    DocumentType, ElementAlternativeRule, ElementAlternativeSet,
    ElementDisclosureDisposition as Disposition, ElementIdentifier, ElementReference, ErrorReason,
    IsoEncodingProfile, Namespace, RequestInformation, RequestPlanErrorReason, RequestPlanProfile,
    RequestedElement, RequestedNamespace, ResponseDocument, ResponseWireErrorReason,
    RetentionIntent, UnverifiedDeviceResponse, VersionErrorReason, encode_device_request_with_info,
    match_document_disclosures,
};
use std::collections::{BTreeMap, BTreeSet};
type Inventory<'a> = BTreeMap<(&'a str, &'a str), (DisclosureOrigin, &'a [u8])>;
fn inventory<'a>(doc: &'a ResponseDocument<'a>) -> Result<(Inventory<'a>, bool), InvariantError> {
    let mut values = BTreeMap::new();
    let mut duplicate = false;
    if let Some(issuer) = doc.issuer_signed().namespaces() {
        for ns in issuer.namespaces().map_err(|_| Reason::InvalidSchema)? {
            let ns = ns.map_err(|_| Reason::InvalidSchema)?;
            for item in ns.items().map_err(|_| Reason::InvalidSchema)? {
                let item = item.map_err(|_| Reason::InvalidSchema)?;
                duplicate |= values
                    .insert(
                        (ns.name().as_str(), item.element_identifier().as_str()),
                        (DisclosureOrigin::Issuer, item.element_value_cbor()),
                    )
                    .is_some();
            }
        }
    }
    for ns in doc
        .device_signed()
        .namespaces()
        .namespaces()
        .map_err(|_| Reason::InvalidSchema)?
    {
        let ns = ns.map_err(|_| Reason::InvalidSchema)?;
        for item in ns.elements().map_err(|_| Reason::InvalidSchema)? {
            let item = item.map_err(|_| Reason::InvalidSchema)?;
            duplicate |= values
                .insert(
                    (ns.name().as_str(), item.identifier().as_str()),
                    (DisclosureOrigin::Device, item.value_cbor()),
                )
                .is_some();
        }
    }
    Ok((values, duplicate))
}
fn expected(
    values: &Inventory<'_>,
    id: &str,
    draft: bool,
    used: &mut BTreeSet<(&'static str, &'static str)>,
) -> Disposition {
    if let Some((origin, _)) = values.get(&("n", id)) {
        let id = if id == "x" { "x" } else { "y" };
        used.insert(("n", id));
        return Disposition::Direct(*origin);
    }
    if draft {
        if id == "x" && values.contains_key(&("n", "a")) && values.contains_key(&("n", "b")) {
            used.insert(("n", "a"));
            used.insert(("n", "b"));
            return Disposition::Alternative { set_index: 0 };
        }
        if values.contains_key(&("n", "c")) {
            used.insert(("n", "c"));
            return Disposition::Alternative {
                set_index: usize::from(id == "x"),
            };
        }
    }
    Disposition::Uncovered
}
/// Assess arbitrary response bytes against independently selected fixed requests.
/// First-byte bit 0 selects draft and bit 1 selects an invalid request index.
/// # Errors
/// Return a fixed logic, reason, span or owner invariant failure.
pub fn exercise_disclosure_match(input: &[u8]) -> Result<(), InvariantError> {
    if input.is_empty() || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let flags = input[0];
    let bytes = input.get(1..).ok_or(Reason::InvalidSchema)?;
    // Reuse the existing negative schema oracle before accepting malformed input.
    crate::exercise_device_response(bytes)?;
    let draft = flags & 1 != 0;
    let encoding = if draft {
        IsoEncodingProfile::Edition2Draft
    } else {
        IsoEncodingProfile::Iso2021
    };
    let response = match UnverifiedDeviceResponse::parse::<4096>(bytes, encoding) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let kind = DocumentType::new("example.id").map_err(|_| Reason::InvalidSchema)?;
    let ns = Namespace::new("n").map_err(|_| Reason::InvalidSchema)?;
    let ids = ["x", "y", "a", "b", "c"].map(ElementIdentifier::new);
    let [x, y, a, b, c] = ids;
    let x = x.map_err(|_| Reason::InvalidSchema)?;
    let y = y.map_err(|_| Reason::InvalidSchema)?;
    let a = a.map_err(|_| Reason::InvalidSchema)?;
    let b = b.map_err(|_| Reason::InvalidSchema)?;
    let c = c.map_err(|_| Reason::InvalidSchema)?;
    let elements = [
        RequestedElement::new(&x, RetentionIntent::TransactionOnly),
        RequestedElement::new(&y, RetentionIntent::IntendToRetain),
    ];
    let groups = [RequestedNamespace::new(&ns, &elements).map_err(|_| Reason::InvalidSchema)?];
    let documents = [DisclosureRequest::new(&kind, &groups).map_err(|_| Reason::InvalidSchema)?];
    let plan = DeviceRequestPlan::new(
        if draft {
            RequestPlanProfile::Edition2Draft
        } else {
            RequestPlanProfile::Iso2021
        },
        &documents,
        None,
    )
    .map_err(|_| Reason::InvalidSchema)?;
    let sx = ElementReference::new(&ns, &x);
    let sy = ElementReference::new(&ns, &y);
    let ab = [
        ElementReference::new(&ns, &a),
        ElementReference::new(&ns, &b),
    ];
    let cs = [ElementReference::new(&ns, &c)];
    let xs = [
        ElementAlternativeSet::new(&ab).map_err(|_| Reason::InvalidSchema)?,
        ElementAlternativeSet::new(&cs).map_err(|_| Reason::InvalidSchema)?,
    ];
    let ys = [ElementAlternativeSet::new(&cs).map_err(|_| Reason::InvalidSchema)?];
    let rules = [
        ElementAlternativeRule::new(&documents[0], &sx, &xs).map_err(|_| Reason::InvalidSchema)?,
        ElementAlternativeRule::new(&documents[0], &sy, &ys).map_err(|_| Reason::InvalidSchema)?,
    ];
    let alternatives = if draft {
        Some(
            DocumentElementAlternatives::new(&plan, DocumentRequestId::new(0), &rules)
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let metadata = if let Some(alternatives) = &alternatives {
        Some(
            DocumentRequestInfo::new(
                &plan,
                DocumentRequestId::new(0),
                DocumentRequestOptions {
                    alternatives: Some(alternatives),
                    ..DocumentRequestOptions::default()
                },
            )
            .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let info = RequestInformation::new(&plan, metadata.as_slice(), None)
        .map_err(|_| Reason::InvalidSchema)?;
    let request =
        encode_device_request_with_info::<4096>(&info).map_err(|_| Reason::InvalidSchema)?;
    if let Some(documents) = response.documents().map_err(|_| Reason::InvalidSchema)? {
        for doc in documents {
            let doc = doc.map_err(|_| Reason::InvalidSchema)?;
            let (values, duplicate) = inventory(&doc)?;
            let result = match_document_disclosures(
                &request,
                DocumentRequestId::new(if flags & 2 != 0 { u64::MAX } else { 0 }),
                &doc,
            );
            let reason = if flags & 2 != 0 {
                Some(ErrorReason::RequestPlan(
                    RequestPlanErrorReason::DocumentReferenceOutOfRange,
                ))
            } else if doc.document_type().as_str() != "example.id" {
                Some(ErrorReason::DisclosureMatch(
                    DisclosureMatchErrorReason::DocumentTypeMismatch,
                ))
            } else if response.version().compare_major(
                mdoc_core::ProtocolVersion::parse("1.0").map_err(|_| Reason::InvalidSchema)?,
            ) == core::cmp::Ordering::Greater
            {
                Some(ErrorReason::ResponseWire(
                    ResponseWireErrorReason::RequestMajorExceeded,
                ))
            } else if response.version().ensure_supported_major().is_err() {
                Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor))
            } else if duplicate {
                Some(ErrorReason::DisclosureMatch(
                    DisclosureMatchErrorReason::AmbiguousReturnedElement,
                ))
            } else {
                None
            };
            if result.as_ref().err().map(|v| v.reason()) != reason {
                return Err(Reason::RejectionReason.into());
            }
            let matched = match result {
                Ok(v) => v,
                Err(_) => continue,
            };
            let mut used = BTreeSet::new();
            let expected = [
                expected(&values, "x", draft, &mut used),
                expected(&values, "y", draft, &mut used),
            ];
            if matched
                .elements()
                .map(|v| v.disposition())
                .collect::<Vec<_>>()
                != expected
                || !core::ptr::eq(matched.request(), &request)
                || !core::ptr::eq(matched.document(), &doc)
                || matched.uncovered_element_count()
                    != expected
                        .iter()
                        .filter(|v| **v == Disposition::Uncovered)
                        .count()
                || matched.unused_disclosure_count()
                    != values
                        .len()
                        .checked_sub(used.len())
                        .ok_or(Reason::InvalidSchema)?
            {
                return Err(Reason::BytePreservation.into());
            }
            for field in matched.disclosures() {
                let (origin, value) = values
                    .get(&(field.namespace(), field.identifier()))
                    .ok_or(Reason::BytePreservation)?;
                if field.origin() != *origin
                    || field.value_cbor() != *value
                    || field.value_cbor().as_ptr() != value.as_ptr()
                    || field.used() != used.contains(&(field.namespace(), field.identifier()))
                    || !core::ptr::eq(field.owner(), &matched)
                {
                    return Err(Reason::BytePreservation.into());
                }
            }
        }
    }
    Ok(())
}
