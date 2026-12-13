// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DeviceRequestPlan, EncodedDeviceRequest, IsoEncodingProfile, MAX_DEVICE_REQUEST_ENCODED_BYTES,
    RequestPlanProfile, encode_device_request, encode_device_request_with_info,
};
use zeroize::Zeroizing;

use crate::RequestError;
use crate::create_selection::{bind_documents, borrow_elements, borrow_namespaces, copy_selection};
use crate::create_use_cases::{bind_cases, borrow_sets, copy_cases};
use crate::define_request_error::from_core;
use crate::prepare_information::with_information;
use crate::v1::{EncodeRequest, EncodedRequest, RequestErrorReason as Reason, RequestProfile};

const MAX_CBOR_BYTES: usize = MAX_DEVICE_REQUEST_ENCODED_BYTES;

fn protected_request(bytes: &[u8]) -> Result<EncodedRequest, RequestError> {
    let mut device_request_cbor = Zeroizing::new(Vec::new());
    device_request_cbor
        .try_reserve_exact(bytes.len())
        .map_err(|_| Reason::AllocationFailed)?;
    device_request_cbor.extend_from_slice(bytes);
    Ok(EncodedRequest {
        device_request_cbor: core::mem::take(&mut *device_request_cbor).into(),
    })
}

/// Encode the ordered SDK selection with the existing ISO DeviceRequest encoder.
///
/// # Errors
/// Returns a stable reason for unsupported profiles, invalid selections, invalid
/// request metadata or references, and local input, allocation or output limits.
pub fn encode_request(request: &EncodeRequest) -> Result<EncodedRequest, RequestError> {
    with_encoded_request(request, |encoded| protected_request(encoded.as_encoded()))?
}

/// Run an operation with the original request plan and its exact ISO encoding.
/// The encoding and all protected selection buffers clear after the callback.
/// # Errors
/// Returns a stable request validation, allocation or encoding reason.
pub fn with_encoded_request<T>(
    request: &EncodeRequest,
    run: impl for<'a> FnOnce(&'a EncodedDeviceRequest<'a>) -> T,
) -> Result<T, RequestError> {
    let (profile, encoding) = match request.profile.as_known() {
        Some(RequestProfile::Iso2021) => (RequestPlanProfile::Iso2021, IsoEncodingProfile::Iso2021),
        Some(RequestProfile::Edition2Draft) => (
            RequestPlanProfile::Edition2Draft,
            IsoEncodingProfile::Edition2Draft,
        ),
        Some(RequestProfile::Unspecified) | None => return Err(Reason::UnsupportedProfile.into()),
    };
    if profile == RequestPlanProfile::Iso2021
        && (request.use_cases.is_set() || request.device_extensions.is_set())
    {
        return Err(Reason::IncompatibleProfile.into());
    }
    let selection = copy_selection(&request.documents)?;
    let elements = borrow_elements(&selection)?;
    let namespaces = borrow_namespaces(&selection, &elements)?;
    let documents = bind_documents(&selection, &namespaces)?;
    let case_input = request.use_cases.as_option().map(copy_cases).transpose()?;
    let sets = case_input.as_deref().map(borrow_sets).transpose()?;
    let cases = case_input
        .as_deref()
        .zip(sets.as_deref())
        .map(|(inputs, sets)| bind_cases(inputs, sets))
        .transpose()?;
    let plan = DeviceRequestPlan::new(profile, &documents, cases.as_deref()).map_err(from_core)?;
    if request.device_extensions.is_set()
        || request.documents.iter().any(|doc| doc.information.is_set())
    {
        with_information(request, &plan, encoding, |information| {
            let encoded = encode_device_request_with_info::<MAX_CBOR_BYTES>(information)
                .map_err(from_core)?;
            Ok(run(&encoded))
        })
    } else {
        let encoded = encode_device_request::<MAX_CBOR_BYTES>(&plan).map_err(from_core)?;
        Ok(run(&encoded))
    }
}
