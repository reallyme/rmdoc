// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::NativeReaderError as Error;
use crate::manage_responses::{MAX_ABI_BYTES, ResponseReservation, map_response_error, new_handle};
use core::{cell::RefCell, ffi::c_void, marker::PhantomData, ptr::NonNull};
use rmdoc_proto_codec::{ProtectedProtobuf, RequestError};

// Repository unit tests need private items; the published package omits tests.
#[cfg(test)]
#[path = "../tests/support/test_verification_scope.rs"]
mod test_verification_scope;

type Execute = unsafe fn(NonNull<c_void>, &[u8]) -> Result<ProtectedProtobuf, RequestError>;

struct Job {
    context: NonNull<c_void>,
    execute: Execute,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum VerificationKind {
    Document,
    #[cfg(feature = "native-batch")]
    Batch,
}
struct Entry {
    ticket: i64,
    kind: VerificationKind,
    job: Option<Job>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Entry>> = const { RefCell::new(None) };
}

struct Registration<'job> {
    ticket: i64,
    borrowed_job: PhantomData<&'job mut ()>,
}

pub(crate) fn with_job_kind<F, R>(
    kind: VerificationKind,
    job: F,
    run: impl FnOnce(i64) -> R,
) -> Result<R, Error>
where
    F: FnOnce(&[u8]) -> Result<ProtectedProtobuf, RequestError>,
{
    let mut job = Some(job);
    let registration = register(&mut job, kind)?;
    let result = run(registration.ticket);
    // The guard removes the entry before the borrowed closure goes out of
    // scope on a return or unwind. Foreign code sees only the numeric ticket.
    drop(registration);
    Ok(result)
}

fn register<F>(job: &mut Option<F>, kind: VerificationKind) -> Result<Registration<'_>, Error>
where
    F: FnOnce(&[u8]) -> Result<ProtectedProtobuf, RequestError>,
{
    ACTIVE
        .try_with(|cell| {
            let mut slot = cell.try_borrow_mut().map_err(|_| Error::InternalFailure)?;
            if slot.is_some() {
                return Err(Error::ResourceExhausted);
            }
            let ticket = new_handle()?;
            *slot = Some(Entry {
                ticket,
                kind,
                job: Some(Job {
                    context: NonNull::from(job).cast(),
                    execute: execute::<F>,
                }),
            });
            Ok(Registration {
                ticket,
                borrowed_job: PhantomData,
            })
        })
        .map_err(|_| Error::InternalFailure)?
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let _ = ACTIVE.try_with(|cell| {
            // No code that holds a TLS borrow invokes platform or provider
            // callbacks. In particular, the registration cannot drop while
            // a call is claiming its ticket.
            if let Ok(mut slot) = cell.try_borrow_mut()
                && slot
                    .as_ref()
                    .is_some_and(|entry| entry.ticket == self.ticket)
            {
                *slot = None;
            }
        });
    }
}

pub(crate) fn verify(ticket: i64, request: &[u8]) -> Result<i64, Error> {
    verify_kind(ticket, request, VerificationKind::Document)
}
pub(crate) fn verify_kind(
    ticket: i64,
    request: &[u8],
    kind: VerificationKind,
) -> Result<i64, Error> {
    if request.len() > MAX_ABI_BYTES {
        return Err(Error::SizeLimit);
    }
    let (job, reservation) = ACTIVE
        .try_with(|cell| {
            let mut slot = cell.try_borrow_mut().map_err(|_| Error::InternalFailure)?;
            let entry = slot
                .as_mut()
                .filter(|entry| entry.ticket == ticket && entry.kind == kind)
                .ok_or(Error::InvalidHandle)?;
            if entry.job.is_none() {
                return Err(Error::InvalidHandle);
            }
            let reservation = ResponseReservation::new()?;
            // Consume the ticket before calling out. A reentrant call sees an
            // empty job and cannot alias the closure or repeat the exchange.
            let job = entry.job.take().ok_or(Error::InvalidHandle)?;
            Ok((job, reservation))
        })
        .map_err(|_| Error::InvalidHandle)??;
    // SAFETY: An entry is only claimable on its original worker. The scoped
    // guard remains live beneath this synchronous invocation, keeping the
    // uniquely borrowed Option<F> valid. The slot can be claimed only once.
    let output = unsafe { (job.execute)(job.context, request) }.map_err(map_response_error)?;
    reservation.publish(output)
}

unsafe fn execute<F>(
    context: NonNull<c_void>,
    request: &[u8],
) -> Result<ProtectedProtobuf, RequestError>
where
    F: FnOnce(&[u8]) -> Result<ProtectedProtobuf, RequestError>,
{
    // SAFETY: register stores a pointer to an Option<F> paired with this
    // monomorphization. The caller has exclusively claimed the live entry.
    let job = unsafe { context.cast::<Option<F>>().as_mut() }.take();
    match job {
        Some(job) => job(request),
        None => Err(rmdoc_proto_codec::v1::RequestErrorReason::InternalEncodingFailure.into()),
    }
}
