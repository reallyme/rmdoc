// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native handle, result framing and memory-boundary checks.
#![allow(
    unsafe_code,
    reason = "exercise the real C ABI with owned test buffers"
)]

use reallyme_mdoc_reader_ffi::{
    NativeReaderError, reallyme_mdoc_reader_request_encode_v1 as encode,
    reallyme_mdoc_reader_response_copy_v1 as copy,
    reallyme_mdoc_reader_response_length_v1 as length,
    reallyme_mdoc_reader_response_release_v1 as release,
};
use std::ptr::{null, null_mut};
use zeroize::Zeroizing;

const COMMAND: &[u8] = include_bytes!("../../../vectors/sdk_request/common.binpb");
const EXPECTED_CBOR: &[u8] = include_bytes!("../../../vectors/requests/common.cbor");

#[test]
fn native_request_lifecycle_and_exact_wire_bytes() {
    let code = |error: NativeReaderError| i64::from(error.code());
    // SAFETY: Null and oversized inputs are rejected before a slice is borrowed.
    assert_eq!(
        unsafe { encode(null(), 1) },
        code(NativeReaderError::InvalidBuffer)
    );
    assert_eq!(
        unsafe { encode(null(), usize::MAX) },
        code(NativeReaderError::SizeLimit)
    );
    // SAFETY: This static initialized array remains readable for the entire call.
    let handle = unsafe { encode(COMMAND.as_ptr(), COMMAND.len()) };
    assert!(handle > 0);
    let mut expected = vec![0x0a, 97, 0x0a, 95];
    expected.extend_from_slice(EXPECTED_CBOR);
    assert_eq!(usize::try_from(length(handle)), Ok(expected.len()));
    assert_eq!(length(-1), code(NativeReaderError::InvalidHandle));

    let mut short = Zeroizing::new([0x15]);
    // SAFETY: Each non-null destination is writable, initialized and exclusive.
    assert_eq!(
        unsafe { copy(handle, short.as_mut_ptr(), short.len()) },
        code(NativeReaderError::BufferTooSmall)
    );
    assert_eq!(*short, [0x15]);
    // SAFETY: Null with a nonzero length is rejected before access.
    assert_eq!(
        unsafe { copy(handle, null_mut(), 1) },
        code(NativeReaderError::InvalidBuffer)
    );
    let mut full = Zeroizing::new(vec![0; expected.len()]);
    // SAFETY: The vector owns the checked initialized output range.
    let written = unsafe { copy(handle, full.as_mut_ptr(), full.len()) };
    assert_eq!(usize::try_from(written), Ok(expected.len()));
    assert_eq!(full.as_slice(), expected);
    assert_eq!(release(handle), 0);
    assert_eq!(release(handle), code(NativeReaderError::InvalidHandle));
    assert_eq!(length(handle), code(NativeReaderError::InvalidHandle));

    // SAFETY: Empty Protobuf is a valid buffer and a request-level failure.
    let bad = unsafe { encode(null(), 0) };
    assert!(bad > handle);
    let mut outcome = [0u8; 2];
    // SAFETY: This test holds exclusive writable access for the entire call.
    assert_eq!(unsafe { copy(bad, outcome.as_mut_ptr(), outcome.len()) }, 2);
    assert_eq!(outcome, [0x10, 0x02]);
    assert_eq!(release(bad), 0);

    let mut open = Vec::new();
    for _ in 0..16 {
        // SAFETY: The request fixture remains valid over each worker call.
        let handle = unsafe { encode(COMMAND.as_ptr(), COMMAND.len()) };
        assert!(handle > bad);
        open.push(handle);
    }
    // SAFETY: Empty Protobuf uses no dereference even when the store is full.
    assert_eq!(
        unsafe { encode(null(), 0) },
        code(NativeReaderError::ResourceExhausted)
    );
    for handle in open {
        assert_eq!(release(handle), 0);
    }
}

#[test]
fn schema_reasons_preserve_the_existing_native_error_discriminants() {
    use rmdoc_proto_codec::v1::NativeErrorReason as Reason;
    for (error, schema, legacy) in [
        (NativeReaderError::InvalidBuffer, Reason::InvalidBuffer, -1),
        (NativeReaderError::SizeLimit, Reason::SizeLimit, -2),
        (NativeReaderError::InvalidHandle, Reason::InvalidHandle, -3),
        (
            NativeReaderError::BufferTooSmall,
            Reason::BufferTooSmall,
            -4,
        ),
        (
            NativeReaderError::ResourceExhausted,
            Reason::ResourceExhausted,
            -5,
        ),
        (
            NativeReaderError::ResponseEncoding,
            Reason::ResponseEncoding,
            -6,
        ),
        (
            NativeReaderError::InternalFailure,
            Reason::InternalFailure,
            -7,
        ),
        (
            NativeReaderError::PlatformFailure,
            Reason::PlatformFailure,
            -8,
        ),
    ] {
        assert_eq!(error.code(), schema as i32);
        assert_eq!(error.code(), legacy);
    }
}
