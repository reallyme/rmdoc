// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The SDK path and the existing core path agree on fixed, independent ISO bytes.

use buffa::{DecodeError, DecodeOptions};
use rmdoc_proto_codec::v1::encode_response::Outcome;
use rmdoc_proto_codec::v1::{EncodeRequest, EncodeResponse, RequestProfile};
use rmdoc_proto_codec::{RequestError, encode_request, encode_request_protobuf};

macro_rules! fixture {
    ($name:literal) => {
        (
            include_bytes!(concat!("../../../vectors/sdk_request/", $name, ".binpb")).as_slice(),
            include_bytes!(concat!("../../../vectors/requests/", $name, ".cbor")).as_slice(),
        )
    };
}

const FIXTURES: &[(&[u8], &[u8])] = &[
    fixture!("common"),
    fixture!("draft-use-case"),
    fixture!("metadata-2021-empty"),
    fixture!("metadata-draft"),
    fixture!("metadata-device-extension"),
    fixture!("metadata-custom-purpose"),
];

#[derive(Debug, thiserror::Error)]
enum TestFailure {
    #[error("fixture protobuf failed to decode")]
    Decode(#[from] DecodeError),
    #[error(transparent)]
    Request(#[from] RequestError),
    #[error("fixture did not produce the success branch")]
    Outcome,
}

#[test]
fn buf_encoded_requests_match_every_pre_refactor_iso_wire_fixture() -> Result<(), TestFailure> {
    let options = DecodeOptions::new().reject_unknown_fields();
    for &(protobuf, expected) in FIXTURES {
        let request = options.decode_from_slice::<EncodeRequest>(protobuf)?;
        assert_eq!(
            encode_request(&request)?.device_request_cbor.as_slice(),
            expected
        );
        let wire = encode_request_protobuf(protobuf)?;
        let response = options.decode_from_slice::<EncodeResponse>(&wire)?;
        let Some(Outcome::Encoded(encoded)) = response.outcome.as_ref() else {
            return Err(TestFailure::Outcome);
        };
        assert_eq!(encoded.device_request_cbor.as_slice(), expected);
    }
    Ok(())
}

#[test]
fn draft_common_request_keeps_the_2021_wire_encoding() -> Result<(), TestFailure> {
    let (protobuf, expected) = fixture!("common");
    let mut request = DecodeOptions::new().decode_from_slice::<EncodeRequest>(protobuf)?;
    request.profile = RequestProfile::Edition2Draft.into();
    assert_eq!(
        encode_request(&request)?.device_request_cbor.as_slice(),
        expected
    );
    Ok(())
}

#[test]
fn common_sdk_response_contains_the_exact_generated_field_numbers_and_cbor()
-> Result<(), TestFailure> {
    let (protobuf, expected_cbor) = fixture!("common");
    let response = encode_request_protobuf(protobuf)?;
    // Field 1 contains the 97-byte success message. Its field 1 contains
    // the existing 95-byte DeviceRequest as a single bytes value.
    let mut expected = vec![0x0a, 97, 0x0a, 95];
    expected.extend_from_slice(expected_cbor);
    assert_eq!(response.as_slice(), expected);
    assert_eq!(format!("{response:?}"), "SecretBytes([REDACTED])");
    Ok(())
}
