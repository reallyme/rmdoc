// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The SDK preserves the exact draft HPKE context bytes and rejects invalid input.

use buffa::{DecodeOptions, Message};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentRequestInfo,
    DocumentRequestOptions, DocumentType, ElementIdentifier, EncryptionParametersBytes,
    IsoEncodingProfile, MAX_ENCRYPTION_PARAMETERS_BYTES, Namespace, ProximityHandoverMethod,
    ReaderError, RequestInformation, RequestPlanProfile, RequestedElement, RequestedNamespace,
    RetentionIntent, UnverifiedProximityTranscript, encode_device_request_with_info,
    encode_encryption_parameters,
};
use rmdoc_proto_codec::v1::{
    DocumentInfo, EncodeRequest, EncodeResponse, RequestErrorReason, RequestProfile,
    ResponseEncryption, encode_response::Outcome,
};
use rmdoc_proto_codec::{RequestError, encode_request_protobuf};
use zeroize::Zeroizing;

const COMMAND: &[u8] = include_bytes!("../../../vectors/sdk_request/common.binpb");
const SESSION: &[u8] = include_bytes!("../../../fuzz/seeds/session_setup/public-raw");

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("fixture Protobuf decoding failed")]
    Decode(#[from] buffa::DecodeError),
    #[error("fixture request encoding failed")]
    Request(#[from] RequestError),
    #[error("fixture core operation failed")]
    Core(#[from] ReaderError),
    #[error("fixture field missing")]
    Missing,
}

fn with_encryption(
    profile: RequestProfile,
    parameters: &[u8],
) -> Result<EncodeResponse, TestError> {
    let decoder = DecodeOptions::new().reject_unknown_fields();
    let mut command = decoder.decode_from_slice::<EncodeRequest>(COMMAND)?;
    command.profile = profile.into();
    let document = command.documents.get_mut(0).ok_or(TestError::Missing)?;
    document.information = DocumentInfo::default().into();
    let info = document
        .information
        .as_option_mut()
        .ok_or(TestError::Missing)?;
    info.response_encryption = ResponseEncryption {
        tagged_encryption_parameters_cbor: parameters.to_vec().into(),
    }
    .into();
    let command = Zeroizing::new(command.encode_to_vec());
    let result = encode_request_protobuf(&command)?;
    Ok(decoder.decode_from_slice::<EncodeResponse>(&result)?)
}

#[test]
fn generated_encryption_field_matches_core_cbor_byte_for_byte() -> Result<(), TestError> {
    let transcript = UnverifiedProximityTranscript::parse::<4096>(
        SESSION,
        ProximityHandoverMethod::Qr,
        IsoEncodingProfile::Edition2Draft,
    )?;
    let parameters = encode_encryption_parameters(
        transcript.reader_key().unverified_key_cbor(),
        Some(b"synthetic nonce"),
    )?;
    let parameters =
        EncryptionParametersBytes::parse::<MAX_ENCRYPTION_PARAMETERS_BYTES>(parameters.as_bytes())?;
    let schema = with_encryption(RequestProfile::Edition2Draft, parameters.as_encoded())?;
    let Some(Outcome::Encoded(encoded)) = schema.outcome.as_ref() else {
        return Err(TestError::Missing);
    };

    let doc_type = DocumentType::new("example.id")?;
    let namespace = Namespace::new("org.example")?;
    let z = ElementIdentifier::new("z")?;
    let a = ElementIdentifier::new("a")?;
    let elements = [
        RequestedElement::new(&z, RetentionIntent::IntendToRetain),
        RequestedElement::new(&a, RetentionIntent::TransactionOnly),
    ];
    let namespaces = [RequestedNamespace::new(&namespace, &elements)?];
    let disclosures = [DisclosureRequest::new(&doc_type, &namespaces)?];
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &disclosures, None)?;
    let documents = [DocumentRequestInfo::with_response_encryption(
        &plan,
        DocumentRequestId::new(0),
        DocumentRequestOptions::default(),
        &parameters,
    )?];
    let information = RequestInformation::new(&plan, &documents, None)?;
    let expected = encode_device_request_with_info::<4096>(&information)?;
    assert_eq!(
        encoded.device_request_cbor.as_slice(),
        expected.as_encoded()
    );
    assert!(
        expected
            .as_encoded()
            .windows(parameters.as_encoded().len())
            .any(|window| window == parameters.as_encoded())
    );
    Ok(())
}

#[test]
fn profile_invalid_bytes_and_local_caps_keep_distinct_sdk_errors() -> Result<(), TestError> {
    let oversized = vec![0; MAX_ENCRYPTION_PARAMETERS_BYTES + 1];
    for (profile, parameters, expected) in [
        (
            RequestProfile::Iso2021,
            b"".as_slice(),
            RequestErrorReason::IncompatibleProfile,
        ),
        (
            RequestProfile::Edition2Draft,
            b"".as_slice(),
            RequestErrorReason::InvalidMetadata,
        ),
        (
            RequestProfile::Edition2Draft,
            b"\xd8\x18\x41\xa0".as_slice(),
            RequestErrorReason::InvalidMetadata,
        ),
        (
            RequestProfile::Edition2Draft,
            oversized.as_slice(),
            RequestErrorReason::InputLimit,
        ),
    ] {
        let result = with_encryption(profile, parameters)?;
        assert!(
            matches!(result.outcome.as_ref(), Some(Outcome::Failure(reason)) if reason.as_known() == Some(expected))
        );
    }
    Ok(())
}
