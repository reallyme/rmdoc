// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::encode_device_request::{encoding_error, request_component, reserved};
use crate::{
    DocumentElementAlternatives, DocumentRequestInfo, ElementAlternativeSet, ErrorReason,
    ReaderError, RequestPlanProfile,
};
use codec_cbor::general::{EncodedCbor, LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};

pub(crate) fn encode_info(
    info: &DocumentRequestInfo<'_>,
    limits: Limits,
) -> Result<EncodedCbor, ReaderError> {
    let profile = info.request_plan().profile();
    let options = info.options();
    let alternatives = options
        .alternatives
        .map(|rules| encode_alternatives(rules, limits, profile))
        .transpose()?;
    let alternatives_frame = alternatives
        .as_ref()
        .map(|encoded| {
            frame_exact(encoded.as_bytes(), limits, LengthPolicy::DefiniteOnly)
                .map_err(encoding_error)
        })
        .transpose()?;
    let mut issuers = reserved(options.issuer_identifiers.map_or(0, <[_]>::len))?;
    if let Some(entries) = options.issuer_identifiers {
        for entry in entries {
            issuers.push(ValueRef::Bytes(entry.as_bytes()));
        }
    }
    let extensions = options
        .extensions
        .map_or(&[][..], |entries| entries.entries());
    let mut frames = reserved(extensions.len())?;
    for entry in extensions {
        frames.push(entry.item().frame());
    }
    let encryption = info
        .response_encryption()
        .map(|bytes| {
            frame_exact(bytes.as_encoded(), limits, LengthPolicy::DefiniteOnly)
                .map_err(encoding_error)
        })
        .transpose()?;
    const KNOWN_FIELDS: usize = 5;
    let capacity = KNOWN_FIELDS
        .checked_add(extensions.len())
        .ok_or(ErrorReason::LengthOverflow)?;
    let mut fields = reserved(capacity)?;
    if let Some(frame) = &alternatives_frame {
        fields.push(MapEntry::new(
            ValueRef::Text("alternativeDataElements"),
            ValueRef::Received(frame),
        ));
    }
    if options.issuer_identifiers.is_some() {
        fields.push(MapEntry::new(
            ValueRef::Text("issuerIdentifiers"),
            ValueRef::Array(&issuers),
        ));
    }
    if let Some(unique) = options.unique_document_set_required {
        fields.push(MapEntry::new(
            ValueRef::Text("uniqueDocSetRequired"),
            ValueRef::Bool(unique),
        ));
    }
    if let Some(bytes) = options.maximum_response_size {
        fields.push(MapEntry::new(
            ValueRef::Text("maximumResponseSize"),
            ValueRef::Unsigned(bytes),
        ));
    }
    if let Some(frame) = &encryption {
        fields.push(MapEntry::new(
            ValueRef::Text("docResponseEncryption"),
            ValueRef::Received(frame),
        ));
    }
    for (extension, frame) in extensions.iter().zip(&frames) {
        fields.push(MapEntry::new(
            ValueRef::Text(extension.key()),
            ValueRef::Received(frame),
        ));
    }
    request_component(&ValueRef::Map(&fields), limits, profile)
}

fn encode_alternatives(
    alternatives: &DocumentElementAlternatives<'_>,
    limits: Limits,
    profile: RequestPlanProfile,
) -> Result<EncodedCbor, ReaderError> {
    let mut rules = reserved(alternatives.rules().len())?;
    for rule in alternatives.rules() {
        let reference = rule.requested_element();
        let source = [
            ValueRef::Text(reference.namespace().as_str()),
            ValueRef::Text(reference.identifier().as_str()),
        ];
        let mut sets = reserved(rule.alternative_sets().len())?;
        for set in rule.alternative_sets() {
            sets.push(encode_set(set, limits, profile)?);
        }
        let sets = crate::encode_metadata_components::array(&sets, limits, profile)?;
        let frame = frame_exact(sets.as_bytes(), limits, LengthPolicy::DefiniteOnly)
            .map_err(encoding_error)?;
        let fields = [
            MapEntry::new(ValueRef::Text("requestedElement"), ValueRef::Array(&source)),
            MapEntry::new(
                ValueRef::Text("alternativeElementSets"),
                ValueRef::Received(&frame),
            ),
        ];
        rules.push(request_component(&ValueRef::Map(&fields), limits, profile)?);
    }
    crate::encode_metadata_components::array(&rules, limits, profile)
}

fn encode_set(
    set: &ElementAlternativeSet<'_>,
    limits: Limits,
    profile: RequestPlanProfile,
) -> Result<EncodedCbor, ReaderError> {
    let mut pairs = reserved(set.elements().len())?;
    for reference in set.elements() {
        pairs.push([
            ValueRef::Text(reference.namespace().as_str()),
            ValueRef::Text(reference.identifier().as_str()),
        ]);
    }
    let mut values = reserved(pairs.len())?;
    for pair in &pairs {
        values.push(ValueRef::Array(pair));
    }
    request_component(&ValueRef::Array(&values), limits, profile)
}
