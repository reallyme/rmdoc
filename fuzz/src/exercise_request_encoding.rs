// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason};
use codec_cbor::general::{CborError, Item, Limits, Profile, validate_exact};
use mdoc_core::{
    DeviceRequestPlan, ErrorReason, RequestEncodingErrorReason, encode_device_request,
};

fn codec<T>(result: Result<T, CborError>) -> Result<T, InvariantError> {
    result.map_err(|_| InvariantReason::InvalidSchema.into())
}
fn field<'a>(item: &Item<'a>, name: &str) -> Result<Item<'a>, InvariantError> {
    let mut children = codec(item.children())?;
    while let Some(key) = children.next() {
        let key = codec(key)?;
        let value = codec(children.next().ok_or(InvariantReason::InvalidSchema)?)?;
        if codec(key.frame().as_text())? == name {
            return Ok(value);
        }
    }
    Err(InvariantReason::BytePreservation.into())
}
fn children<'a>(item: &Item<'a>) -> Result<Vec<Item<'a>>, InvariantError> {
    codec(item.children())?.map(codec).collect()
}
fn embedded<'a>(item: &Item<'a>) -> Result<Item<'a>, InvariantError> {
    let wrapper = codec(item.frame().tagged_bytes())?;
    if wrapper.tag() != 24 {
        return Err(InvariantReason::BytePreservation.into());
    }
    codec(wrapper.validate_embedded(Profile::preferred(), Limits::default()))
}
pub(crate) fn check_encoded_plan(plan: &DeviceRequestPlan<'_>) -> Result<(), InvariantError> {
    let encoded =
        encode_device_request::<65536>(plan).map_err(|_| InvariantReason::ProviderFailure)?;
    if !core::ptr::eq(encoded.plan(), plan) {
        return Err(InvariantReason::BytePreservation.into());
    }
    let root = codec(validate_exact(
        encoded.as_encoded(),
        Profile::preferred(),
        Limits::default(),
    ))?;
    if codec(field(&root, "version")?.frame().as_text())? != plan.wire_version() {
        return Err(InvariantReason::VersionBoundary.into());
    }
    let docs = children(&field(&root, "docRequests")?)?;
    if docs.len() != plan.documents().len() {
        return Err(InvariantReason::BytePreservation.into());
    }
    for (doc, selection) in docs.iter().zip(plan.documents()) {
        if children(doc)?.len() != 2 {
            return Err(InvariantReason::BytePreservation.into());
        }
        let items = embedded(&field(doc, "itemsRequest")?)?;
        if codec(field(&items, "docType")?.frame().as_text())? != selection.document_type().as_str()
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let groups = children(&field(&items, "nameSpaces")?)?;
        if groups.len()
            != selection
                .namespaces()
                .len()
                .checked_mul(2)
                .ok_or(InvariantReason::InvalidSchema)?
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        for (pair, group) in groups.as_chunks::<2>().0.iter().zip(selection.namespaces()) {
            if codec(pair[0].frame().as_text())? != group.namespace().as_str() {
                return Err(InvariantReason::BytePreservation.into());
            }
            let fields = children(&pair[1])?;
            if fields.len()
                != group
                    .elements()
                    .len()
                    .checked_mul(2)
                    .ok_or(InvariantReason::InvalidSchema)?
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            for (pair, element) in fields.as_chunks::<2>().0.iter().zip(group.elements()) {
                if codec(pair[0].frame().as_text())? != element.identifier().as_str()
                    || codec(pair[1].frame().as_bool())? != element.retention().intends_to_retain()
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
            }
        }
    }
    if let Some(cases) = plan.use_cases() {
        let info = embedded(&field(&root, "deviceRequestInfo")?)?;
        let actual = children(&field(&info, "useCases")?)?;
        if actual.len() != cases.len() {
            return Err(InvariantReason::BytePreservation.into());
        }
        for (actual, expected) in actual.iter().zip(cases) {
            if codec(field(actual, "mandatory")?.frame().as_bool())?
                != expected.requirement().is_mandatory()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            let sets = children(&field(actual, "documentSets")?)?;
            if sets.len() != expected.document_sets().len() {
                return Err(InvariantReason::BytePreservation.into());
            }
            for (set, expected) in sets.iter().zip(expected.document_sets()) {
                let ids = children(set)?;
                if ids.len() != expected.request_ids().len() {
                    return Err(InvariantReason::BytePreservation.into());
                }
                for (actual, expected) in ids.iter().zip(expected.request_ids()) {
                    if codec(actual.frame().integer())?.to_i128() != i128::from(expected.value()) {
                        return Err(InvariantReason::BytePreservation.into());
                    }
                }
            }
            let fields = children(actual)?.len();
            if let Some(hint) = expected.purpose_hint() {
                let hints = field(actual, "purposeHints")?;
                if fields != 6
                    || children(&hints)?.len() != 2
                    || codec(field(&hints, hint.controller())?.frame().integer())?.to_i128()
                        != i128::from(hint.code())
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
            } else if fields != 4 {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
    } else if children(&root)?.len() != 4 {
        return Err(InvariantReason::BytePreservation.into());
    }
    if encode_device_request::<32>(plan).err().map(|e| e.reason())
        != Some(ErrorReason::RequestEncoding(
            RequestEncodingErrorReason::OutputTooLarge,
        ))
    {
        return Err(InvariantReason::ByteLimit.into());
    }
    Ok(())
}
