// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeError, DecodeOptions, Message};
use codec_proto::guarded::SecretBytes;
use zeroize::Zeroizing;

use crate::v1::encode_response::Outcome;
use crate::v1::{
    BatchAcceptanceOutcome, BatchAcceptancePolicy, EncodeRequest, EncodeResponse,
    RequestErrorReason as Reason, VerifyBatchRequest, VerifyBatchResponse, VerifyResponse,
};
use crate::{RequestError, encode_request};

/// Local limit on a binary SDK command, including Protobuf framing.
pub const MAX_ENCODE_REQUEST_PROTOBUF_BYTES: usize = 2_097_152;
const MAX_VERIFY_RESPONSE_PROTOBUF_BYTES: usize = 2_097_152;
const MAX_PROTOBUF_ELEMENT_MEMORY: usize = 8_388_608;
const MAX_PROTOBUF_DEPTH: u32 = 16;
const MAX_BATCH_POLICY_PROTOBUF_BYTES: usize = 128;
const MAX_BATCH_OUTCOME_PROTOBUF_BYTES: usize = 65_536;

fn decode_reason(error: DecodeError) -> Reason {
    match error {
        DecodeError::UnknownFieldLimitExceeded => Reason::UnknownProtobufField,
        DecodeError::MessageTooLarge
        | DecodeError::ElementMemoryLimitExceeded
        | DecodeError::RecursionLimitExceeded => Reason::InputLimit,
        _ => Reason::MalformedProtobuf,
    }
}

/// Process a v1 binary Protobuf command and serialize its typed outcome.
///
/// The caller retains ownership of the input. The returned Protobuf buffer and
/// decoded temporary messages clear their owned storage on drop. The CBOR in a
/// successful outcome is the exact output of the core encoder.
///
/// # Errors
/// Request failures are returned in the response's failure field. An outer error
/// means the response itself could not be allocated or encoded.
pub fn encode_request_protobuf(input: &[u8]) -> Result<SecretBytes, RequestError> {
    let outcome = match decode_request_protobuf(input).and_then(|request| encode_request(&request))
    {
        Ok(encoded) => Outcome::Encoded(encoded),
        Err(error) => Outcome::Failure(error.reason().into()),
    };
    let response = EncodeResponse {
        outcome: Some(outcome),
    };
    encode_protected(&response, usize::MAX)
}

/// Decode a bounded SDK selection for use with the original-request callback.
/// # Errors
/// Returns a fixed malformed input, unknown field or resource-limit reason.
pub fn decode_request_protobuf(input: &[u8]) -> Result<EncodeRequest, RequestError> {
    DecodeOptions::new()
        .with_max_message_size(MAX_ENCODE_REQUEST_PROTOBUF_BYTES)
        .with_element_memory_limit(MAX_PROTOBUF_ELEMENT_MEMORY)
        .with_recursion_limit(MAX_PROTOBUF_DEPTH)
        .reject_unknown_fields()
        .decode_from_slice::<EncodeRequest>(input)
        .map_err(|error| decode_reason(error).into())
}

/// Serialize a typed reader result into a protected Protobuf buffer.
/// # Errors
/// Returns a fixed output budget, allocation or encoding failure.
pub fn encode_verification_protobuf(
    response: &VerifyResponse,
) -> Result<SecretBytes, RequestError> {
    encode_protected(response, MAX_VERIFY_RESPONSE_PROTOBUF_BYTES)
}

/// Decode an explicit schema-owned batch policy without retaining unknown fields.
/// The mDL acceptance operation validates the supported enumeration selections.
/// # Errors
/// Return fixed malformed, unknown-field or local input-budget reasons.
pub fn decode_batch_acceptance_policy_protobuf(
    input: &[u8],
) -> Result<BatchAcceptancePolicy, RequestError> {
    DecodeOptions::new()
        .with_max_message_size(MAX_BATCH_POLICY_PROTOBUF_BYTES)
        .with_element_memory_limit(MAX_PROTOBUF_ELEMENT_MEMORY)
        .with_recursion_limit(MAX_PROTOBUF_DEPTH)
        .reject_unknown_fields()
        .decode_from_slice::<BatchAcceptancePolicy>(input)
        .map_err(|error| decode_reason(error).into())
}

/// Encode a generated batch summary into a protected, bounded SDK buffer.
/// A serialized summary is data and cannot construct a sealed acceptance receipt.
/// # Errors
/// Return fixed output-budget, allocation or encoding failures.
pub fn encode_batch_acceptance_protobuf(
    response: &BatchAcceptanceOutcome,
) -> Result<SecretBytes, RequestError> {
    encode_protected(response, MAX_BATCH_OUTCOME_PROTOBUF_BYTES)
}

/// Decode a complete aggregate command under the guarded SDK budgets.
/// # Errors
/// Return fixed malformed, unknown-field or resource-limit reasons.
pub fn decode_batch_request_protobuf(input: &[u8]) -> Result<VerifyBatchRequest, RequestError> {
    DecodeOptions::new()
        .with_max_message_size(MAX_ENCODE_REQUEST_PROTOBUF_BYTES)
        .with_element_memory_limit(MAX_PROTOBUF_ELEMENT_MEMORY)
        .with_recursion_limit(MAX_PROTOBUF_DEPTH)
        .reject_unknown_fields()
        .decode_from_slice::<VerifyBatchRequest>(input)
        .map_err(|error| decode_reason(error).into())
}

/// Encode the aggregate outcome into protected, bounded storage.
/// # Errors
/// Return fixed output-budget, allocation or encoding failures.
pub fn encode_batch_verification_protobuf(
    response: &VerifyBatchResponse,
) -> Result<SecretBytes, RequestError> {
    encode_protected(response, MAX_VERIFY_RESPONSE_PROTOBUF_BYTES)
}

fn encode_protected(response: &impl Message, ceiling: usize) -> Result<SecretBytes, RequestError> {
    let size = response
        .try_encoded_len()
        .map_err(|_| Reason::InternalEncodingFailure)?;
    let size = usize::try_from(size).map_err(|_| Reason::InternalEncodingFailure)?;
    if size > ceiling {
        return Err(Reason::OutputLimit.into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(size)
        .map_err(|_| Reason::AllocationFailed)?;
    response
        .try_encode(&mut *bytes)
        .map_err(|_| Reason::InternalEncodingFailure)?;
    Ok(core::mem::take(&mut *bytes).into())
}
