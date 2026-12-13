// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::NativeReaderError as Error;
use crate::manage_responses::{ResponseReservation, encode, length, release};
use crate::reallyme_mdoc_reader_verify_proximity_v1 as native_verify;
use rmdoc_proto_codec::v1::{VerificationErrorReason, VerifyResponse, verify_response::Outcome};
use rmdoc_proto_codec::{ProtectedProtobuf, RequestError, encode_verification_protobuf};
use std::cell::Cell;

fn call(ticket: i64, request: &[u8]) -> i64 {
    // SAFETY: the immutable Rust slice is live during this synchronous ABI call.
    unsafe { native_verify(ticket, request.as_ptr(), request.len()) }
}

fn result() -> Result<ProtectedProtobuf, RequestError> {
    encode_verification_protobuf(&VerifyResponse {
        outcome: Some(Outcome::Failure(
            VerificationErrorReason::SessionFailed.into(),
        )),
    })
}

fn with_job<F, R>(job: F, run: impl FnOnce(i64) -> R) -> Result<R, Error>
where
    F: FnOnce(&[u8]) -> Result<ProtectedProtobuf, RequestError>,
{
    super::with_job_kind(super::VerificationKind::Document, job, run)
}

#[test]
fn ticket_scope_thread_isolation_claim_and_result_reservation() -> Result<(), Error> {
    let active = Cell::new(0);
    let calls = Cell::new(0);
    let unrelated = encode(&[])?;
    let invalid = i64::from(Error::InvalidHandle.code());
    let exhausted = i64::from(Error::ResourceExhausted.code());
    let old_ticket = with_job(
        |request| {
            calls.set(calls.get() + 1);
            assert_eq!(request, b"accepted request");
            assert_eq!(call(active.get(), request), invalid);
            result()
        },
        |ticket| -> Result<i64, Error> {
            active.set(ticket);
            assert_eq!(call(unrelated, &[]), invalid);
            assert_eq!(release(ticket), Err(Error::InvalidHandle));
            assert_eq!(
                with_job(|_| result(), |_| ()),
                Err(Error::ResourceExhausted)
            );
            let another = std::thread::spawn(move || call(ticket, &[]));
            assert_eq!(another.join().map_err(|_| Error::InternalFailure)?, invalid);
            // SAFETY: null nonempty input is rejected before any borrow or claim.
            let null = unsafe { native_verify(ticket, core::ptr::null(), 1) };
            assert_eq!(null, i64::from(Error::InvalidBuffer.code()));
            let slots = (0..15)
                .map(|_| ResponseReservation::new())
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(call(ticket, &[]), exhausted);
            assert_eq!(calls.get(), 0);
            drop(slots);
            let response = call(ticket, b"accepted request");
            assert!(response > 0);
            assert_ne!(response, ticket);
            assert!(length(response)? > 0);
            assert_eq!(call(ticket, &[]), invalid);
            release(response)?;
            assert_eq!(length(response), Err(Error::InvalidHandle));
            Ok(ticket)
        },
    )??;
    assert_eq!(calls.get(), 1);
    assert_eq!(call(old_ticket, &[]), invalid);
    release(unrelated)?;

    let unused = with_job(|_| result(), |ticket| ticket)?;
    assert_eq!(call(unused, &[]), invalid);
    let damaged = Cell::new(0);
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_job(
            |_| result(),
            |ticket| {
                damaged.set(ticket);
                std::panic::resume_unwind(Box::new(()));
            },
        )
    }));
    assert!(unwind.is_err());
    assert_eq!(call(damaged.get(), &[]), invalid);

    with_job(
        |_| std::panic::resume_unwind(Box::new(())),
        |ticket| {
            assert_eq!(call(ticket, &[]), i64::from(Error::InternalFailure.code()));
            assert_eq!(call(ticket, &[]), invalid);
        },
    )?;
    let slots = (0..16)
        .map(|_| ResponseReservation::new())
        .collect::<Result<Vec<_>, _>>()?;
    drop(slots);
    Ok(())
}
