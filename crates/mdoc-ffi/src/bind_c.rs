// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::NativeReaderError as Error;
use crate::define_error::ffi_result;
use crate::manage_responses::{MAX_ABI_BYTES, copy, encode, length, release};

fn check_buffer(pointer: *const u8, size: usize) -> Result<(), Error> {
    if size > MAX_ABI_BYTES {
        return Err(Error::SizeLimit);
    }
    if size > 0 && (pointer.is_null() || pointer.addr().checked_add(size).is_none()) {
        return Err(Error::InvalidBuffer);
    }
    Ok(())
}

pub(crate) unsafe fn with_input<R>(
    input: *const u8,
    input_len: usize,
    run: impl FnOnce(&[u8]) -> Result<R, Error>,
) -> Result<R, Error> {
    check_buffer(input, input_len)?;
    let bytes = if input_len == 0 {
        &[]
    } else {
        // SAFETY: The checked non-null range is bounded. The caller
        // guarantees initialization, allocation, lifetime and immutability.
        unsafe { core::slice::from_raw_parts(input, input_len) }
    };
    run(bytes)
}

/// Encode binary Protobuf `EncodeRequest` and return a positive response handle.
/// A negative value denotes a native error. The caller releases a successful handle.
/// # Safety
/// A non-null range accepted by the size check must be readable and initialized
/// in one live allocation for the entire call without concurrent mutation.
/// Null input for a nonempty command returns a native buffer error.
/// The adapter never retains the pointer and may be called on any worker thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn reallyme_mdoc_reader_request_encode_v1(
    input: *const u8,
    input_len: usize,
) -> i64 {
    // SAFETY: The ABI caller supplies the live read-only range required by with_input.
    ffi_result(|| unsafe { with_input(input, input_len, encode) })
}

/// Return the full response byte length, or a stable negative ABI error.
#[unsafe(no_mangle)]
pub extern "C" fn reallyme_mdoc_reader_response_length_v1(handle: i64) -> i64 {
    ffi_result(|| length(handle))
}

/// Copy the entire response, returning bytes written or a stable negative ABI error.
/// # Safety
/// A non-null range accepted by the size check must be writable in one live
/// allocation, initialized and exclusively borrowed for the call. A null
/// destination for a nonzero capacity returns a native buffer error. The
/// caller owns and clears the resulting copy. The adapter retains no pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn reallyme_mdoc_reader_response_copy_v1(
    handle: i64,
    output: *mut u8,
    output_len: usize,
) -> i64 {
    ffi_result(|| {
        check_buffer(output.cast_const(), output_len)?;
        let bytes = if output_len == 0 {
            &mut []
        } else {
            // SAFETY: The checked non-null range is bounded. The caller
            // guarantees initialized writable bytes, lifetime and exclusivity.
            unsafe { core::slice::from_raw_parts_mut(output, output_len) }
        };
        copy(handle, bytes)
    })
}

/// Release and wipe the response, returning zero or a stable negative ABI error.
#[unsafe(no_mangle)]
pub extern "C" fn reallyme_mdoc_reader_response_release_v1(handle: i64) -> i64 {
    ffi_result(|| release(handle))
}
