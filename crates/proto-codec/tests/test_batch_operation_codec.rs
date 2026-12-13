// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Independent Buf fixtures cover the complete aggregate command and result.
use buffa::{DecodeOptions, Message};
use rmdoc_proto_codec::v1::{
    BatchAcceptanceDisposition, BatchMultiplicity, RequestErrorReason as Reason,
    VerifyBatchRequest, VerifyBatchResponse, batch_source_association::Source,
    verify_batch_response::Outcome,
};
use rmdoc_proto_codec::{decode_batch_request_protobuf, encode_batch_verification_protobuf};
use zeroize::{Zeroize, ZeroizeOnDrop};
#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("batch adapter rejected input")]
    Adapter(#[from] rmdoc_proto_codec::RequestError),
    #[error("batch decoder rejected input")]
    Decode(#[from] buffa::DecodeError),
    #[error("batch fixture unavailable")]
    Fixture,
}
const COMMAND: &[u8] =
    include_bytes!("../../../vectors/sdk_batch/request-aggregate-positive.binpb");
const RESPONSE: &[u8] =
    include_bytes!("../../../vectors/sdk_batch/response-aggregate-positive.binpb");
#[test]
fn independent_buf_command_and_result_are_exact_and_guarded() -> Result<(), TestError> {
    static_assertions::assert_impl_all!(VerifyBatchRequest:Zeroize,ZeroizeOnDrop);
    static_assertions::assert_impl_all!(VerifyBatchResponse:Zeroize,ZeroizeOnDrop);
    let mut command = decode_batch_request_protobuf(COMMAND)?;
    assert_eq!(
        command.multiplicity.as_known(),
        Some(BatchMultiplicity::SingleDocument)
    );
    assert_eq!(
        command.associations[0].source,
        Some(Source::PlainDocumentIndex(0))
    );
    assert_eq!(command.encode_to_vec(), COMMAND);
    let mut result = DecodeOptions::new()
        .reject_unknown_fields()
        .decode_from_slice::<VerifyBatchResponse>(RESPONSE)?;
    let Some(Outcome::Assessed(assessed)) = result.outcome.as_ref() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(
        assessed
            .acceptance
            .as_option()
            .map(|a| a.disposition.as_known()),
        Some(Some(BatchAcceptanceDisposition::Accepted))
    );
    assert_eq!(
        assessed.associations[0].disclosures[0]
            .value_cbor
            .as_slice(),
        b"\xf5"
    );
    assert_eq!(&*encode_batch_verification_protobuf(&result)?, RESPONSE);
    assert!(format!("{result:?}").contains("[REDACTED]"));
    command.zeroize();
    result.zeroize();
    assert!(command.associations.is_empty());
    assert!(result.outcome.is_none());
    Ok(())
}
#[test]
fn unknown_root_and_nested_fields_and_input_budget_are_fixed_failures() {
    for input in [
        b"\x40\x01".as_slice(),
        b"\x12\x02\x18\x01".as_slice(),
        b"\x0a\x02\x28\x01".as_slice(),
    ] {
        assert_eq!(
            decode_batch_request_protobuf(input)
                .err()
                .map(|e| e.reason()),
            Some(Reason::UnknownProtobufField)
        );
    }
    assert_eq!(
        decode_batch_request_protobuf(&[0; 2_097_153])
            .err()
            .map(|e| e.reason()),
        Some(Reason::InputLimit)
    );
}
#[test]
fn malformed_lengths_and_overlong_varints_never_decode() {
    for (input, expected) in [
        (b"\x0a\xff\xff\xff\xff\x7f".as_slice(), Reason::InputLimit),
        (b"\x1a\x08\x10\x80".as_slice(), Reason::MalformedProtobuf),
        (
            b"\x28\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01".as_slice(),
            Reason::MalformedProtobuf,
        ),
    ] {
        assert_eq!(
            decode_batch_request_protobuf(input)
                .err()
                .map(|e| e.reason()),
            Some(expected)
        );
    }
}

#[test]
fn output_budget_rejects_large_guarded_result_without_truncation() -> Result<(), TestError> {
    let mut result = DecodeOptions::new().decode_from_slice::<VerifyBatchResponse>(RESPONSE)?;
    let Some(Outcome::Assessed(assessed)) = result.outcome.as_mut() else {
        return Err(TestError::Fixture);
    };
    assessed
        .associations
        .get_mut(0)
        .ok_or(TestError::Fixture)?
        .disclosures
        .get_mut(0)
        .ok_or(TestError::Fixture)?
        .value_cbor = vec![0u8; 2_097_153].into();
    assert_eq!(
        encode_batch_verification_protobuf(&result)
            .err()
            .map(|e| e.reason()),
        Some(Reason::OutputLimit)
    );
    Ok(())
}
