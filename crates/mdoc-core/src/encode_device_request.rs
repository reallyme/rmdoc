// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentRequestInfo, ErrorReason,
    IsoEncodingProfile, ReaderError, RequestEncodingErrorReason, RequestInfoErrorReason,
    RequestInformation, RequestPlanProfile, WireErrorReason, validate_iso_value,
};
use codec_cbor::general::{
    CborError, EncodedCbor, ErrorReason as CodecReason, LengthPolicy, Limits, MapEntry, Profile,
    ValueRef, frame_exact,
};
use zeroize::ZeroizeOnDrop;

/// Local complete DeviceRequest output cap, not an ISO limit.
pub const MAX_DEVICE_REQUEST_ENCODED_BYTES: usize = 1_048_576;
pub(crate) const ENCODED_REQUEST_TAG: u64 = 24;

/// Protected DeviceRequest bytes encoded from the actual borrowed selection plan.
/// No reader authentication, transport delivery or response satisfaction is proved.
/// Optional metadata is included by the information-aware entry point.
/// ReaderAuth/readerAuthAll signatures and authenticated delivery are separate.
///
/// Encoding cannot outlive its actual plan:
/// ```compile_fail
/// use mdoc_core::{
///     DeviceRequestPlan, DisclosureRequest, EncodedDeviceRequest, ReaderError,
///     RequestPlanProfile, encode_device_request,
/// };
/// fn invalid_request<'a>(
///     documents: &'a [DisclosureRequest<'a>],
/// ) -> Result<EncodedDeviceRequest<'a>, ReaderError> {
///     let plan = DeviceRequestPlan::new(RequestPlanProfile::Iso2021, documents, None)?;
///     encode_device_request::<4096>(&plan)
/// }
/// ```
pub struct EncodedDeviceRequest<'a> {
    encoded: EncodedCbor,
    plan: &'a DeviceRequestPlan<'a>,
    information: Option<&'a RequestInformation<'a>>,
    version: &'static str,
    has_reader_authentication: bool,
}
// EncodedCbor clears the only owned byte allocation, including partial failures.
impl ZeroizeOnDrop for EncodedDeviceRequest<'_> {}
impl<'a> EncodedDeviceRequest<'a> {
    /// Borrow the complete exact encoding to encrypt or bind to a transaction.
    ///
    /// The returned bytes cannot outlive their protected encoding owner:
    /// ```compile_fail
    /// use mdoc_core::EncodedDeviceRequest;
    /// fn invalid_output<'a>(owner: EncodedDeviceRequest<'a>) -> &'a [u8] {
    ///     owner.as_encoded()
    /// }
    /// ```
    #[must_use]
    pub fn as_encoded(&self) -> &[u8] {
        self.encoded.as_bytes()
    }
    /// Borrow optional metadata whose actual owners are retained by this output.
    #[must_use]
    pub const fn information(&self) -> Option<&'a RequestInformation<'a>> {
        self.information
    }
    /// Actual encoded version, including device-level extensions without use cases.
    #[must_use]
    pub const fn wire_version(&self) -> &'static str {
        self.version
    }
    /// Whether a reader-authentication envelope was assembled into the encoded request.
    #[must_use]
    pub const fn has_reader_authentication(&self) -> bool {
        self.has_reader_authentication
    }
    /// Borrow the actual plan whose ordered selections and version were encoded.
    #[must_use]
    pub const fn plan(&self) -> &'a DeviceRequestPlan<'a> {
        self.plan
    }
}
impl core::fmt::Debug for EncodedDeviceRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncodedDeviceRequest(REDACTED)")
    }
}

/// Encode the supported selection plan through the published shared codec.
/// 2021 8.3.2.1.2.1 / DIS 10.2.2/.3 require each ItemsRequest to be a
/// tagged byte string. New preferred framing preserves ordered document indices
/// and exact text/retention values; it does not sort or merge equal document types.
/// Draft use cases use a separate tagged DeviceRequestInfo and select version 1.1.
/// Engagement-major checks and authentication/delivery remain the caller's responsibility.
/// # Errors
/// Returns fixed caller/local-output, allocation, arithmetic or codec-contract reasons.
pub fn encode_device_request<'a, const MAX_BYTES: usize>(
    plan: &'a DeviceRequestPlan<'a>,
) -> Result<EncodedDeviceRequest<'a>, ReaderError> {
    encode_request::<MAX_BYTES>(plan, None, &[])
}

/// Encode every validated document/device metadata selection under its actual plan.
/// Returned bytes retain the metadata owner as well as the plan. No signature or
/// response satisfaction is established. Opaque Ext bytes are never normalized.
///
/// ```compile_fail
/// use mdoc_core::{
///     EncodedDeviceRequest, ReaderError, RequestInformation, encode_device_request_with_info,
/// };
/// fn invalid<'a>(
///     information: RequestInformation<'a>,
/// ) -> Result<EncodedDeviceRequest<'a>, ReaderError> {
///     encode_device_request_with_info::<4096>(&information)
/// }
/// ```
/// # Errors
/// Return fixed context, allocation, encoding, arithmetic or output-limit reasons.
pub fn encode_device_request_with_info<'a, const MAX_BYTES: usize>(
    information: &'a RequestInformation<'a>,
) -> Result<EncodedDeviceRequest<'a>, ReaderError> {
    encode_request::<MAX_BYTES>(information.request_plan(), Some(information), &[])
}

pub(crate) fn encode_request<'a, const MAX_BYTES: usize>(
    plan: &'a DeviceRequestPlan<'a>,
    information: Option<&'a RequestInformation<'a>>,
    authentication: &[crate::SignedReaderAuthentication<'_>],
) -> Result<EncodedDeviceRequest<'a>, ReaderError> {
    if information.is_some_and(|info| !core::ptr::eq(info.request_plan(), plan)) {
        return Err(RequestInfoErrorReason::ContextMismatch.into());
    }
    let whole_request = authentication
        .iter()
        .any(|auth| auth.target() == crate::ReaderAuthenticationTarget::AllDocuments);
    let version = if whole_request {
        "1.1"
    } else {
        information.map_or(plan.wire_version(), RequestInformation::wire_version)
    };
    let profile = plan.profile();
    let ceiling = MAX_BYTES.min(MAX_DEVICE_REQUEST_ENCODED_BYTES);
    if ceiling == 0 {
        return Err(RequestEncodingErrorReason::OutputTooLarge.into());
    }
    let limits = Limits::default()
        .with_output_bytes(ceiling)
        .map_err(encoding_error)?;
    let mut documents = reserved(plan.documents().len())?;
    let mut staged_bytes = 0usize;
    for (index, selection) in plan.documents().iter().enumerate() {
        let id =
            DocumentRequestId::new(u64::try_from(index).map_err(|_| ErrorReason::LengthOverflow)?);
        let metadata = information.and_then(|info| info.document(id));
        let items = encode_items(selection, metadata, limits, profile)?;
        let bytes = ValueRef::Bytes(items.as_bytes());
        let items_request = MapEntry::new(
            ValueRef::Text("itemsRequest"),
            ValueRef::Tag(ENCODED_REQUEST_TAG, &bytes),
        );
        let auth = authentication
            .iter()
            .find(|auth| auth.target() == crate::ReaderAuthenticationTarget::Document(id))
            .map(|auth| frame_exact(auth.as_encoded(), limits, LengthPolicy::DefiniteOnly))
            .transpose()
            .map_err(encoding_error)?;
        let document = if let Some(frame) = &auth {
            let fields = [
                items_request,
                MapEntry::new(ValueRef::Text("readerAuth"), ValueRef::Received(frame)),
            ];
            request_component(&ValueRef::Map(&fields), limits, profile)?
        } else {
            request_component(&ValueRef::Map(&[items_request]), limits, profile)?
        };
        staged_bytes = staged_bytes
            .checked_add(document.as_bytes().len())
            .ok_or(ErrorReason::LengthOverflow)?;
        if staged_bytes > ceiling {
            return Err(RequestEncodingErrorReason::OutputTooLarge.into());
        }
        documents.push(document);
    }
    let mut frames = reserved(documents.len())?;
    for document in &documents {
        frames.push(
            frame_exact(document.as_bytes(), limits, LengthPolicy::DefiniteOnly)
                .map_err(encoding_error)?,
        );
    }
    let mut values = reserved(frames.len())?;
    for frame in &frames {
        values.push(ValueRef::Received(frame));
    }
    let extensions = information.and_then(RequestInformation::device_extensions);
    let info = if plan.use_cases().is_some() || extensions.is_some() {
        Some(crate::encode_request_info::encode_info(
            plan.use_cases(),
            extensions,
            limits,
            profile,
        )?)
    } else {
        None
    };
    if let Some(info) = &info {
        staged_bytes = staged_bytes
            .checked_add(info.as_bytes().len())
            .ok_or(ErrorReason::LengthOverflow)?;
        if staged_bytes > ceiling {
            return Err(RequestEncodingErrorReason::OutputTooLarge.into());
        }
    }
    let info_bytes = info
        .as_ref()
        .map(|encoded| ValueRef::Bytes(encoded.as_bytes()));
    let whole_frames =
        crate::assemble_reader_authentication::whole_request_frames(authentication, limits)?;
    let mut whole_values = reserved(whole_frames.len())?;
    whole_values.extend(whole_frames.iter().map(ValueRef::Received));
    let mut fields = reserved(4)?;
    fields.push(MapEntry::new(
        ValueRef::Text("version"),
        ValueRef::Text(version),
    ));
    fields.push(MapEntry::new(
        ValueRef::Text("docRequests"),
        ValueRef::Array(&values),
    ));
    if let Some(bytes) = &info_bytes {
        fields.push(MapEntry::new(
            ValueRef::Text("deviceRequestInfo"),
            ValueRef::Tag(ENCODED_REQUEST_TAG, bytes),
        ));
    }
    if whole_request {
        fields.push(MapEntry::new(
            ValueRef::Text("readerAuthAll"),
            ValueRef::Array(&whole_values),
        ));
    }
    let encoded = request_component(&ValueRef::Map(&fields), limits, profile)?;
    validate_iso_value::<MAX_DEVICE_REQUEST_ENCODED_BYTES>(
        encoded.as_bytes(),
        profile.encoding_profile(),
    )?;
    Ok(EncodedDeviceRequest {
        encoded,
        plan,
        information,
        version,
        has_reader_authentication: !authentication.is_empty(),
    })
}

fn encode_items(
    selection: &DisclosureRequest<'_>,
    information: Option<&DocumentRequestInfo<'_>>,
    limits: Limits,
    profile: RequestPlanProfile,
) -> Result<EncodedCbor, ReaderError> {
    // Staging vectors hold only borrowed identifiers and public intention flags.
    // No identifier bytes are copied outside the codec's protected output owners.
    let mut element_maps = reserved(selection.namespaces().len())?;
    for namespace in selection.namespaces() {
        let mut entries = reserved(namespace.elements().len())?;
        for element in namespace.elements() {
            entries.push(MapEntry::new(
                ValueRef::Text(element.identifier().as_str()),
                ValueRef::Bool(element.retention().intends_to_retain()),
            ));
        }
        element_maps.push(entries);
    }
    let mut namespaces = reserved(selection.namespaces().len())?;
    for (namespace, elements) in selection.namespaces().iter().zip(&element_maps) {
        namespaces.push(MapEntry::new(
            ValueRef::Text(namespace.namespace().as_str()),
            ValueRef::Map(elements),
        ));
    }
    let info = information
        .map(|info| crate::encode_document_request_info::encode_info(info, limits))
        .transpose()?;
    let info_frame = info
        .as_ref()
        .map(|info| {
            frame_exact(info.as_bytes(), limits, LengthPolicy::DefiniteOnly).map_err(encoding_error)
        })
        .transpose()?;
    let mut fields = reserved(3)?;
    fields.push(MapEntry::new(
        ValueRef::Text("docType"),
        ValueRef::Text(selection.document_type().as_str()),
    ));
    fields.push(MapEntry::new(
        ValueRef::Text("nameSpaces"),
        ValueRef::Map(&namespaces),
    ));
    if let Some(frame) = &info_frame {
        fields.push(MapEntry::new(
            ValueRef::Text("requestInfo"),
            ValueRef::Received(frame),
        ));
    }
    request_component(&ValueRef::Map(&fields), limits, profile)
}

pub(crate) fn request_component(
    value: &ValueRef<'_>,
    limits: Limits,
    profile: RequestPlanProfile,
) -> Result<EncodedCbor, ReaderError> {
    let encoding = match profile.encoding_profile() {
        IsoEncodingProfile::Iso2021 => Profile::new(
            codec_cbor::general::Serialization::Received,
            LengthPolicy::DefiniteOnly,
            codec_cbor::general::FloatPolicy::All,
            codec_cbor::general::MapOrdering::Received,
        )
        .map_err(encoding_error)?,
        IsoEncodingProfile::Edition2Draft => Profile::preferred(),
    };
    codec_cbor::general::encode(value, encoding, limits).map_err(encoding_error)
}

pub(crate) fn reserved<T>(count: usize) -> Result<Vec<T>, ReaderError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| ErrorReason::AllocationFailed)?;
    Ok(values)
}
pub(crate) fn encoding_error(error: CborError) -> ReaderError {
    match error.reason() {
        CodecReason::OutputLimit => RequestEncodingErrorReason::OutputTooLarge.into(),
        CodecReason::AllocationFailure => ErrorReason::AllocationFailed.into(),
        CodecReason::ArithmeticOverflow => ErrorReason::LengthOverflow.into(),
        CodecReason::DepthLimit
        | CodecReason::NodeLimit
        | CodecReason::EntryLimit
        | CodecReason::ByteStringLimit
        | CodecReason::TextLimit
        | CodecReason::WorkLimit => WireErrorReason::ResourceLimit.into(),
        _ => WireErrorReason::ProviderContract.into(),
    }
}
