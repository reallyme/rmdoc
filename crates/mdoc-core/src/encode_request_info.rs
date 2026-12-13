// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::encode_device_request::encoding_error;
use crate::encode_device_request::{request_component, reserved};
use crate::{ErrorReason, ReaderError, RequestExtensions, RequestPlanProfile, RequestUseCase};
use codec_cbor::general::{EncodedCbor, LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};

pub(crate) fn encode_info(
    cases: Option<&[RequestUseCase<'_>]>,
    extensions: Option<&RequestExtensions<'_>>,
    limits: Limits,
    profile: RequestPlanProfile,
) -> Result<EncodedCbor, ReaderError> {
    let encoded_cases = cases
        .map(|cases| {
            let mut encoded = reserved(cases.len())?;
            for case in cases {
                encoded.push(encode_case(case, limits, profile)?);
            }
            crate::encode_metadata_components::array(&encoded, limits, profile)
        })
        .transpose()?;
    let cases_frame = encoded_cases
        .as_ref()
        .map(|encoded| {
            frame_exact(encoded.as_bytes(), limits, LengthPolicy::DefiniteOnly)
                .map_err(encoding_error)
        })
        .transpose()?;
    let entries = extensions.map_or(&[][..], RequestExtensions::entries);
    let mut frames = reserved(entries.len())?;
    for extension in entries {
        frames.push(extension.item().frame());
    }
    let count = entries
        .len()
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    let mut fields = reserved(count)?;
    if let Some(frame) = &cases_frame {
        fields.push(MapEntry::new(
            ValueRef::Text("useCases"),
            ValueRef::Received(frame),
        ));
    }
    for (extension, frame) in entries.iter().zip(&frames) {
        fields.push(MapEntry::new(
            ValueRef::Text(extension.key()),
            ValueRef::Received(frame),
        ));
    }
    request_component(&ValueRef::Map(&fields), limits, profile)
}

fn encode_case(
    case: &RequestUseCase<'_>,
    limits: Limits,
    profile: RequestPlanProfile,
) -> Result<EncodedCbor, ReaderError> {
    let mut sets = reserved(case.document_sets().len())?;
    for set in case.document_sets() {
        let mut ids = reserved(set.request_ids().len())?;
        for id in set.request_ids() {
            ids.push(ValueRef::Unsigned(id.value()));
        }
        sets.push(ids);
    }
    let mut alternatives = reserved(sets.len())?;
    for set in &sets {
        alternatives.push(ValueRef::Array(set));
    }
    // DIS 10.2.5 uses a controller-to-int map. Preserve the full CBOR int domain
    // for custom controllers; ISO's reviewed controller keeps its standard codes.
    let mut hints = reserved(case.purpose_hints().count())?;
    for hint in case.purpose_hints() {
        let code = if hint.is_negative() {
            ValueRef::Negative(hint.cbor_argument())
        } else {
            ValueRef::Unsigned(hint.cbor_argument())
        };
        hints.push(MapEntry::new(ValueRef::Text(hint.controller()), code));
    }
    let mut fields = reserved(3)?;
    fields.push(MapEntry::new(
        ValueRef::Text("mandatory"),
        ValueRef::Bool(case.requirement().is_mandatory()),
    ));
    fields.push(MapEntry::new(
        ValueRef::Text("documentSets"),
        ValueRef::Array(&alternatives),
    ));
    if !hints.is_empty() {
        fields.push(MapEntry::new(
            ValueRef::Text("purposeHints"),
            ValueRef::Map(&hints),
        ));
    }
    request_component(&ValueRef::Map(&fields), limits, profile)
}
