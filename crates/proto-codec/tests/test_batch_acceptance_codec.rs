// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Batch commands and summaries use only bounded generated Protobuf messages.
use buffa::DecodeOptions;
use rmdoc_proto_codec::v1::{
    BatchAcceptanceDisposition as Disposition, BatchAcceptanceOutcome, BatchAcceptancePolicy,
    BatchAgeRequirement as Age, BatchAssociationAcceptance, BatchSizePolicy as Size,
    RequestErrorReason as Reason,
};
use rmdoc_proto_codec::{
    RequestError, decode_batch_acceptance_policy_protobuf, encode_batch_acceptance_protobuf,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("batch protocol adapter failed")]
    Request(#[from] RequestError),
    #[error("batch protocol decoding failed")]
    Decode(#[from] buffa::DecodeError),
}
#[test]
fn policy_and_result_follow_the_schema_byte_for_byte() -> Result<(), TestError> {
    static_assertions::assert_impl_all!(BatchAcceptancePolicy:Zeroize,ZeroizeOnDrop);
    static_assertions::assert_impl_all!(BatchAcceptanceOutcome:Zeroize,ZeroizeOnDrop);
    let policy_bytes = include_bytes!("../../../vectors/sdk_batch/policy-positive.binpb");
    assert_eq!(policy_bytes, b"\x08\x02\x10\x01");
    let policy = decode_batch_acceptance_policy_protobuf(policy_bytes)?;
    assert_eq!(policy.age_requirement.as_known(), Some(Age::Positive));
    assert_eq!(policy.size_policy.as_known(), Some(Size::ReportOnly));
    let expected = include_bytes!("../../../vectors/sdk_batch/outcome-positive.binpb");
    let decoded = DecodeOptions::new()
        .reject_unknown_fields()
        .decode_from_slice::<BatchAcceptanceOutcome>(expected)?;
    assert_eq!(&*encode_batch_acceptance_protobuf(&decoded)?, expected);
    let mut outcome = BatchAcceptanceOutcome::default()
        .with_disposition(Disposition::Accepted)
        .with_unique_document_count(1);
    let bytes = encode_batch_acceptance_protobuf(&outcome)?;
    assert_eq!(&*bytes, b"\x08\x01\x10\x01");
    let roundtrip = DecodeOptions::new()
        .reject_unknown_fields()
        .decode_from_slice::<BatchAcceptanceOutcome>(&bytes)?;
    assert_eq!(roundtrip, outcome);
    assert!(format!("{roundtrip:?}").contains("[REDACTED]"));
    outcome.zeroize();
    assert_eq!(
        outcome.disposition.as_known(),
        Some(Disposition::Unspecified)
    );
    assert_eq!(outcome.unique_document_count, 0);
    Ok(())
}
#[test]
fn unknown_malformed_and_oversized_inputs_have_fixed_reasons() -> Result<(), TestError> {
    for (input, expected) in [
        (&b"\x18\x01"[..], Reason::UnknownProtobufField),
        (&b"\x08\x80"[..], Reason::MalformedProtobuf),
    ] {
        assert_eq!(
            decode_batch_acceptance_policy_protobuf(input)
                .err()
                .map(|e| e.reason()),
            Some(expected)
        );
    }
    assert_eq!(
        decode_batch_acceptance_policy_protobuf(&[0; 129])
            .err()
            .map(|e| e.reason()),
        Some(Reason::InputLimit)
    );
    let exact_policy = b"\x08\x02\x10\x01".repeat(32);
    assert_eq!(exact_policy.len(), 128);
    assert_eq!(
        decode_batch_acceptance_policy_protobuf(&exact_policy)?
            .age_requirement
            .as_known(),
        Some(Age::Positive)
    );
    let unknown = decode_batch_acceptance_policy_protobuf(b"\x08\x63\x10\x01")?;
    assert_eq!(unknown.age_requirement.as_known(), None);
    let mut outcome = BatchAcceptanceOutcome::default();
    outcome.associations = (0..32768)
        .map(|_| BatchAssociationAcceptance::default())
        .collect();
    assert_eq!(encode_batch_acceptance_protobuf(&outcome)?.len(), 65536);
    outcome
        .associations
        .push(BatchAssociationAcceptance::default());
    assert_eq!(
        encode_batch_acceptance_protobuf(&outcome)
            .err()
            .map(|e| e.reason()),
        Some(Reason::OutputLimit)
    );
    Ok(())
}
