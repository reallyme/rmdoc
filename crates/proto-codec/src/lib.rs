// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Request-encoding operations for the reader SDK.

// Production code uses checked arithmetic and `TryFrom` conversions; tests may
// use plain arithmetic on fixed fixtures.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::as_conversions)
)]

mod create_alternatives;
mod create_selection;
mod create_use_cases;
mod define_request_error;
mod encode_protobuf;
mod encode_request;
mod prepare_information;

pub use define_request_error::RequestError;
pub use encode_protobuf::{
    MAX_ENCODE_REQUEST_PROTOBUF_BYTES, decode_batch_acceptance_policy_protobuf,
    decode_batch_request_protobuf, decode_request_protobuf, encode_batch_acceptance_protobuf,
    encode_batch_verification_protobuf, encode_request_protobuf, encode_verification_protobuf,
};
pub use encode_request::{encode_request, with_encoded_request};
pub use rmdoc_proto::v1;

pub use codec_proto::guarded::SecretBytes as ProtectedProtobuf;
