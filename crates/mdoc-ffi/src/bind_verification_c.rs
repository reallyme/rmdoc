// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::bind_c::with_input;
use crate::define_error::ffi_result;
use crate::manage_verification::verify;

/// Verify one `EncodeRequest` on its provisioning worker and return an owned
/// `VerifyResponse` handle or a negative native error. The caller releases a
/// positive handle with the common response release operation.
/// # Safety
/// A nonempty request range must be readable and initialized in one allocation
/// for the whole synchronous call, including native channel callbacks. The
/// caller must prevent concurrent mutation and use an off-UI worker.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn reallyme_mdoc_reader_verify_proximity_v1(
    ticket: i64,
    input: *const u8,
    input_len: usize,
) -> i64 {
    // SAFETY: The caller guarantees the bounded range is valid through the
    // exchange. TLS validates the numeric ticket without dereferencing it.
    ffi_result(|| unsafe { with_input(input, input_len, |bytes| verify(ticket, bytes)) })
}

/// Run one binary `VerifyBatchRequest` under its actual deployment capabilities.
/// The positive response handle contains a generated `VerifyBatchResponse`.
/// A document-operation ticket cannot be used here, nor a batch ticket at the
/// single-document entry point. A wrong operation does not consume the ticket.
/// # Safety
/// The input range must be initialized, immutable and readable in one allocation
/// throughout the synchronous call and callbacks. Use the provisioning worker.
#[cfg(feature = "native-batch")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn reallyme_mdoc_reader_verify_batch_v1(
    ticket: i64,
    input: *const u8,
    input_len: usize,
) -> i64 {
    // SAFETY: The caller retains the immutable initialized range for the full
    // worker-local invocation. The typed ticket is checked before any job runs.
    ffi_result(|| unsafe {
        with_input(input, input_len, |bytes| {
            crate::manage_verification::verify_kind(
                ticket,
                bytes,
                crate::manage_verification::VerificationKind::Batch,
            )
        })
    })
}
