// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SDK command and request policy failures have fixed, non-sensitive outcomes.

use buffa::{DecodeOptions, EnumValue};
use rmdoc_proto_codec::v1::encode_response::Outcome;
use rmdoc_proto_codec::v1::{
    DocumentInfo, EncodeRequest, EncodeResponse, EncodedRequest, Extension,
    RequestErrorReason as Reason, RequestProfile, RetentionIntent,
};
use rmdoc_proto_codec::{
    MAX_ENCODE_REQUEST_PROTOBUF_BYTES, RequestError, encode_request, encode_request_protobuf,
};
use static_assertions::assert_impl_all;
use zeroize::{Zeroize, ZeroizeOnDrop};

const COMMON: &[u8] = include_bytes!("../../../vectors/sdk_request/common.binpb");
const USE_CASE: &[u8] = include_bytes!("../../../vectors/sdk_request/draft-use-case.binpb");
const METADATA: &[u8] = include_bytes!("../../../vectors/sdk_request/metadata-draft.binpb");

assert_impl_all!(EncodeRequest: Zeroize, ZeroizeOnDrop, Send, Sync);
assert_impl_all!(EncodeResponse: Zeroize, ZeroizeOnDrop, Send, Sync);
assert_impl_all!(EncodedRequest: Zeroize, ZeroizeOnDrop, Send, Sync);
assert_impl_all!(Extension: Zeroize, ZeroizeOnDrop, Send, Sync);

#[derive(Debug, thiserror::Error)]
enum TestFailure {
    #[error("fixture protobuf failed to decode")]
    Decode(#[from] buffa::DecodeError),
    #[error(transparent)]
    Request(#[from] RequestError),
    #[error("fixture field absent")]
    Missing,
}

fn reason_of_wire(input: &[u8]) -> Result<Option<Reason>, TestFailure> {
    let wire = encode_request_protobuf(input)?;
    let response = DecodeOptions::new().decode_from_slice::<EncodeResponse>(&wire)?;
    Ok(match response.outcome.as_ref() {
        Some(Outcome::Failure(reason)) => reason.as_known(),
        _ => None,
    })
}

#[test]
fn malformed_unknown_nested_and_oversized_frames_receive_serialized_failures()
-> Result<(), TestFailure> {
    let too_large = vec![0; MAX_ENCODE_REQUEST_PROTOBUF_BYTES + 1];
    // Nested unknown field 31 is inside a document, rather than the top-level request.
    let nested_unknown = [0x08, 0x01, 0x12, 0x03, 0xf8, 0x01, 0x01];
    let unknown = [0xf8, 0x01, 0x01];
    let invalid_utf8 = [0x08, 0x01, 0x12, 0x03, 0x0a, 0x01, 0xff];
    for (input, expected) in [
        (&[0x12, 0x03, 0x0a][..], Reason::MalformedProtobuf),
        (&invalid_utf8[..], Reason::MalformedProtobuf),
        (&unknown[..], Reason::UnknownProtobufField),
        (&nested_unknown[..], Reason::UnknownProtobufField),
        (&too_large[..], Reason::InputLimit),
    ] {
        assert_eq!(reason_of_wire(input)?, Some(expected));
    }
    Ok(())
}

#[test]
fn unset_or_unknown_profile_and_retention_are_rejected() -> Result<(), TestFailure> {
    let options = DecodeOptions::new();
    for profile in [RequestProfile::Unspecified.into(), EnumValue::Unknown(42)] {
        let mut request = options.decode_from_slice::<EncodeRequest>(COMMON)?;
        request.profile = profile;
        assert_eq!(
            encode_request(&request).err().map(RequestError::reason),
            Some(Reason::UnsupportedProfile)
        );
    }
    let mut request = options.decode_from_slice::<EncodeRequest>(COMMON)?;
    let document = request.documents.get_mut(0).ok_or(TestFailure::Missing)?;
    let namespace = document.namespaces.get_mut(0).ok_or(TestFailure::Missing)?;
    let selection = namespace.elements.get_mut(0).ok_or(TestFailure::Missing)?;
    selection.retention = RetentionIntent::Unspecified.into();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::InvalidSelection)
    );
    Ok(())
}

#[test]
fn validates_draft_metadata_profile_and_actual_use_case_array() -> Result<(), TestFailure> {
    let options = DecodeOptions::new();
    let mut request = options.decode_from_slice::<EncodeRequest>(USE_CASE)?;
    request.profile = RequestProfile::Iso2021.into();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::IncompatibleProfile)
    );

    request.profile = RequestProfile::Edition2Draft.into();
    let cases = request
        .use_cases
        .as_option_mut()
        .ok_or(TestFailure::Missing)?;
    let case = cases.cases.get_mut(0).ok_or(TestFailure::Missing)?;
    let set = case.document_sets.get_mut(0).ok_or(TestFailure::Missing)?;
    set.request_ids = vec![u64::MAX, 0].into();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::InvalidReference)
    );

    let mut request = options.decode_from_slice::<EncodeRequest>(METADATA)?;
    let document = request.documents.get_mut(0).ok_or(TestFailure::Missing)?;
    let metadata = document
        .information
        .as_option_mut()
        .ok_or(TestFailure::Missing)?;
    let extensions = metadata
        .extensions
        .as_option_mut()
        .ok_or(TestFailure::Missing)?;
    let extension = extensions.entries.get_mut(0).ok_or(TestFailure::Missing)?;
    extension.value_cbor = vec![0xff].into();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::InvalidMetadata)
    );
    Ok(())
}

#[test]
fn duplicate_selection_and_document_count_cap_are_enforced() -> Result<(), TestFailure> {
    let options = DecodeOptions::new();
    let mut request = options.decode_from_slice::<EncodeRequest>(COMMON)?;
    let document = request.documents.get_mut(0).ok_or(TestFailure::Missing)?;
    let namespace = document.namespaces.get_mut(0).ok_or(TestFailure::Missing)?;
    let first = namespace
        .elements
        .first()
        .ok_or(TestFailure::Missing)?
        .clone();
    namespace.elements.push(first);
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::InvalidSelection)
    );

    let mut request = options.decode_from_slice::<EncodeRequest>(COMMON)?;
    let document = request
        .documents
        .first()
        .ok_or(TestFailure::Missing)?
        .clone();
    request.documents = vec![document; mdoc_core::MAX_REQUEST_PLAN_DOCUMENTS + 1].into();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::InputLimit)
    );
    Ok(())
}

#[test]
fn explicit_empty_draft_metadata_fails_and_generated_debug_redacts() -> Result<(), TestFailure> {
    let mut request = DecodeOptions::new().decode_from_slice::<EncodeRequest>(COMMON)?;
    request.profile = RequestProfile::Edition2Draft.into();
    let document = request.documents.get_mut(0).ok_or(TestFailure::Missing)?;
    document.information = DocumentInfo::default().into();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::InvalidMetadata)
    );
    assert!(!format!("{request:?}").contains("example.id"));
    assert!(!format!("{request:?}").contains("org.example"));
    request.zeroize();
    assert!(request.documents.is_empty());
    Ok(())
}

#[test]
fn small_wire_input_cannot_amplify_into_unbounded_repeated_storage() -> Result<(), TestFailure> {
    // A document encoded as an empty embedded message takes two wire bytes.
    // Even before ISO validation, its in-memory slot is much larger.
    let mut input = Vec::from([0x08, 0x01]);
    input.extend([0x12, 0x00].repeat(200_000));
    assert!(input.len() < MAX_ENCODE_REQUEST_PROTOBUF_BYTES);
    let options = DecodeOptions::new().with_element_memory_limit(8_388_608);
    assert!(matches!(
        options.decode_from_slice::<EncodeRequest>(&input),
        Err(buffa::DecodeError::ElementMemoryLimitExceeded),
    ));
    assert_eq!(reason_of_wire(&input)?, Some(Reason::InputLimit));
    Ok(())
}

#[test]
fn empty_present_draft_lists_and_reserved_extension_keys_fail() -> Result<(), TestFailure> {
    let options = DecodeOptions::new();
    let mut request = options.decode_from_slice::<EncodeRequest>(USE_CASE)?;
    let cases = request
        .use_cases
        .as_option_mut()
        .ok_or(TestFailure::Missing)?;
    cases.cases.clear();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::InvalidSelection)
    );

    let mut request = options.decode_from_slice::<EncodeRequest>(METADATA)?;
    let document = request.documents.get_mut(0).ok_or(TestFailure::Missing)?;
    let metadata = document
        .information
        .as_option_mut()
        .ok_or(TestFailure::Missing)?;
    let extensions = metadata
        .extensions
        .as_option_mut()
        .ok_or(TestFailure::Missing)?;
    let extension = extensions.entries.get_mut(0).ok_or(TestFailure::Missing)?;
    extension.key = "maximumResponseSize".into();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::InvalidMetadata)
    );
    Ok(())
}

#[test]
fn valid_metadata_cannot_push_the_iso_request_past_its_output_limit() -> Result<(), TestFailure> {
    use rmdoc_proto_codec::v1::Extensions;

    let mut request = DecodeOptions::new().decode_from_slice::<EncodeRequest>(COMMON)?;
    request.profile = RequestProfile::Edition2Draft.into();
    let mut document = request
        .documents
        .first()
        .ok_or(TestFailure::Missing)?
        .clone();
    // Four distinct, correctly framed 65,000-byte values keep each document
    // under its extension budget. Five such documents exceed the ISO output cap.
    const LENGTH: usize = 65_000;
    let mut cbor = vec![0x59, 0xfd, 0xe8];
    cbor.extend(vec![0; LENGTH]);
    let entries = ["a", "b", "c", "d"]
        .into_iter()
        .map(|key| {
            Extension::default()
                .with_key(key)
                .with_value_cbor(cbor.clone())
        })
        .collect::<Vec<_>>();
    document.information = DocumentInfo::default()
        .with_extensions(Extensions::default().with_entries(entries))
        .into();
    request.documents = vec![document; 5].into();
    assert_eq!(
        encode_request(&request).err().map(RequestError::reason),
        Some(Reason::OutputLimit)
    );
    Ok(())
}

#[test]
fn malformed_command_uses_the_stable_failure_tag_and_reason() -> Result<(), TestFailure> {
    let response = encode_request_protobuf(&[0x00])?;
    assert_eq!(response.as_slice(), [0x10, 0x01]);
    Ok(())
}

#[test]
fn fragmented_guarded_requests_match_fixture_and_clone_clears_independently()
-> Result<(), TestFailure> {
    use buffa::bytes::Buf;

    let options = DecodeOptions::new().reject_unknown_fields();
    let expected = options.decode_from_slice::<EncodeRequest>(METADATA)?;
    for boundary in 0..=METADATA.len() {
        let mut fragments = METADATA[..boundary].chain(&METADATA[boundary..]);
        let mut decoded = options.decode::<EncodeRequest>(&mut fragments)?;
        assert_eq!(decoded, expected);
        let independent = decoded.clone();
        decoded.zeroize();
        assert!(decoded.documents.is_empty());
        assert_eq!(independent, expected);
    }
    Ok(())
}

#[test]
fn fragmented_late_invalid_text_preserves_the_typed_failure() {
    use buffa::bytes::Buf;

    // A valid profile is decoded before a nested document's invalid UTF-8.
    let wire = [0x08, 0x01, 0x12, 0x03, 0x0a, 0x01, 0xff];
    for boundary in 0..=wire.len() {
        let mut fragments = wire[..boundary].chain(&wire[boundary..]);
        assert!(matches!(
            DecodeOptions::new()
                .reject_unknown_fields()
                .decode::<EncodeRequest>(&mut fragments),
            Err(buffa::DecodeError::InvalidUtf8),
        ));
    }
}
