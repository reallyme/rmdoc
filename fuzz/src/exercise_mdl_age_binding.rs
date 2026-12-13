// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason as Reason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentElementAlternatives, DocumentRequestId as Id,
    DocumentRequestInfo, DocumentRequestOptions, DocumentType, ElementAlternativeRule,
    ElementAlternativeSet, ElementIdentifier, ElementReference, ErrorReason, IsoEncodingProfile,
    Namespace, RequestInformation, RequestPlanProfile, RequestedElement, RequestedNamespace,
    RetentionIntent, UnverifiedDeviceResponse, encode_device_request_with_info,
    match_document_disclosures,
};
use mdoc_mdl::{
    AgeConclusion as Conclusion, ISO_MDL_NAMESPACE as NS, IsoAttribute, IsoAttributeValue,
    MDL_DOCUMENT_TYPE as DOC, MdlDocument, MdlErrorReason, ParsedIsoAttribute,
    match_mdl_age_disclosures,
};
use std::collections::BTreeMap;

/// Inspect arbitrary responses under exact original direct or alternative age targets.
/// Two selector bytes choose profile/target route and the original two-digit age.
/// # Errors
/// Return fixed inference, witness, source, original-owner or rejection invariants.
pub fn exercise_mdl_age_binding(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() < 2 || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let draft = input[0] & 1 != 0;
    let alternative = draft && input[0] & 2 != 0;
    let query = input[1] % 100;
    let bytes = input.get(2..).ok_or(Reason::InvalidSchema)?;
    crate::exercise_mdl_attributes(bytes)?;
    let encoding = if draft {
        IsoEncodingProfile::Edition2Draft
    } else {
        IsoEncodingProfile::Iso2021
    };
    let response = match UnverifiedDeviceResponse::parse::<4096>(bytes, encoding) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let kind = DocumentType::new(DOC).map_err(|_| Reason::InvalidSchema)?;
    let ns = Namespace::new(NS).map_err(|_| Reason::InvalidSchema)?;
    let name = format!("age_over_{query:02}");
    let target = ElementIdentifier::new(&name).map_err(|_| Reason::InvalidSchema)?;
    let height = ElementIdentifier::new("height").map_err(|_| Reason::InvalidSchema)?;
    let selected = if alternative { &height } else { &target };
    let elements = [RequestedElement::new(
        selected,
        RetentionIntent::TransactionOnly,
    )];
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
    let source = ElementReference::new(&ns, &height);
    let targets = [ElementReference::new(&ns, &target)];
    let sets = [ElementAlternativeSet::new(&targets).map_err(|_| Reason::InvalidSchema)?];
    let rules = if alternative {
        Some(
            ElementAlternativeRule::new(&documents[0], &source, &sets)
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let alternatives = if alternative {
        Some(
            DocumentElementAlternatives::new(&plan, Id::new(0), rules.as_slice())
                .map_err(|_| Reason::InvalidSchema)?,
        )
    } else {
        None
    };
    let metadata = if let Some(alternatives) = &alternatives {
        Some(
            DocumentRequestInfo::new(
                &plan,
                Id::new(0),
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
    if let Some(docs) = response.documents().map_err(|_| Reason::InvalidSchema)? {
        for doc in docs {
            let doc = doc.map_err(|_| Reason::InvalidSchema)?;
            let mdl = match MdlDocument::parse(&doc) {
                Ok(v) => v,
                Err(e) => {
                    crate::exercise_mdl_attributes::rejected(e)?;
                    continue;
                }
            };
            let generic = match match_document_disclosures(&request, Id::new(0), &doc) {
                Ok(v) => v,
                Err(e) => match e.reason() {
                    ErrorReason::Version(_)
                    | ErrorReason::ResponseWire(_)
                    | ErrorReason::AllocationFailed
                    | ErrorReason::DisclosureMatch(_) => continue,
                    _ => return Err(Reason::RejectionReason.into()),
                },
            };
            let mut values = BTreeMap::new();
            for (position, field) in generic.disclosures().enumerate() {
                if field.namespace() != NS {
                    continue;
                }
                if let Some(IsoAttribute::AgeOver(age)) =
                    IsoAttribute::from_identifier(field.identifier())
                        .map_err(|_| Reason::InvalidSchema)?
                {
                    let parsed =
                        ParsedIsoAttribute::parse(field.identifier(), field.value_cbor(), encoding)
                            .map_err(|_| Reason::InvalidSchema)?;
                    let IsoAttributeValue::Flag(value) = parsed.value() else {
                        return Err(Reason::InvalidSchema.into());
                    };
                    if values
                        .insert(
                            age,
                            (value.value().map_err(|_| Reason::InvalidSchema)?, position),
                        )
                        .is_some()
                    {
                        return Err(Reason::InvalidSchema.into());
                    }
                }
            }
            let max_true = values
                .iter()
                .filter(|(_, v)| v.0)
                .map(|(age, _)| *age)
                .max();
            let min_false = values
                .iter()
                .filter(|(_, v)| !v.0)
                .map(|(age, _)| *age)
                .min();
            let contradictory = matches!((max_true,min_false),(Some(a),Some(b)) if a>=b);
            let result = match_mdl_age_disclosures(&generic, &mdl);
            if contradictory {
                if result.err().map(|e| e.reason()) != Some(MdlErrorReason::ContradictoryAge) {
                    return Err(Reason::RejectionReason.into());
                }
                continue;
            }
            let ages = result.map_err(|_| Reason::ProviderFailure)?;
            if ages.returned_attestation_count() != values.len()
                || ages.returned_recommendation_exceeded() != (values.len() > 2)
                || !core::ptr::eq(ages.disclosure_match(), &generic)
                || !core::ptr::eq(ages.mdl_document(), &mdl)
            {
                return Err(Reason::BytePreservation.into());
            }
            let binding = if alternative {
                ages.alternative_age(0, 0, 0)
            } else {
                ages.requested_age(0, 0)
            }
            .map_err(|_| Reason::ProviderFailure)?;
            let best = values
                .range(query..)
                .find(|(_, v)| v.0)
                .or_else(|| values.range(..=query).rev().find(|(_, v)| !v.0));
            let expected = best.map_or(Conclusion::Undetermined, |(_, v)| {
                if v.0 {
                    Conclusion::AtLeastRequested
                } else {
                    Conclusion::BelowRequested
                }
            });
            if binding.conclusion().map_err(|_| Reason::ProviderFailure)? != expected
                || binding.target_identifier().as_str() != name
                || !core::ptr::eq(binding.source_selection(), &elements[0])
                || !core::ptr::eq(binding.owner(), &ages)
            {
                return Err(Reason::BytePreservation.into());
            }
            let witness = binding.witness().map_err(|_| Reason::ProviderFailure)?;
            match (best, witness) {
                (None, None) => {}
                (Some((_, (_, position))), Some(witness)) => {
                    let original = generic
                        .disclosures()
                        .nth(*position)
                        .ok_or(Reason::InvalidSchema)?;
                    if witness.identifier() != original.identifier()
                        || witness.origin() != original.origin()
                        || witness.value_cbor() != original.value_cbor()
                        || witness.value_cbor().as_ptr() != original.value_cbor().as_ptr()
                    {
                        return Err(Reason::BytePreservation.into());
                    }
                }
                _ => return Err(Reason::BytePreservation.into()),
            }
        }
    }
    Ok(())
}
