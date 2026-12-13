// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::NativeReaderError as Error;
use rmdoc_proto_codec::{
    MAX_ENCODE_REQUEST_PROTOBUF_BYTES, ProtectedProtobuf, RequestError, encode_request_protobuf,
    v1::RequestErrorReason,
};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
#[cfg(feature = "jni")]
use zeroize::Zeroizing;

const MAX_PENDING_RESPONSES: usize = 16;
pub(crate) const MAX_ABI_BYTES: usize = MAX_ENCODE_REQUEST_PROTOBUF_BYTES;

struct Response {
    handle: i64,
    bytes: Option<ProtectedProtobuf>,
}

struct Store {
    responses: [Option<Response>; MAX_PENDING_RESPONSES],
}

static RESPONSES: Mutex<Store> = Mutex::new(Store {
    responses: [const { None }; MAX_PENDING_RESPONSES],
});
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn responses() -> MutexGuard<'static, Store> {
    // Every store mutation is a single slot assignment, so a panic on another
    // thread cannot leave a partially updated slot. Recovering the guard keeps
    // existing handles releasable instead of failing every later call.
    RESPONSES.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn encode(input: &[u8]) -> Result<i64, Error> {
    if input.len() > MAX_ABI_BYTES {
        return Err(Error::SizeLimit);
    }
    let reservation = ResponseReservation::new()?;
    reservation.publish(encode_request_protobuf(input).map_err(map_response_error)?)
}

pub(crate) fn map_response_error(error: RequestError) -> Error {
    match error.reason() {
        RequestErrorReason::AllocationFailed => Error::ResourceExhausted,
        RequestErrorReason::OutputLimit => Error::SizeLimit,
        _ => Error::ResponseEncoding,
    }
}

pub(crate) fn new_handle() -> Result<i64, Error> {
    // Response handles and verification tickets share one sequence. An ID
    // cannot name both kinds of object or become valid again after release.
    NEXT_HANDLE
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| Error::ResourceExhausted)
}

pub(crate) struct ResponseReservation(Option<i64>);

impl ResponseReservation {
    pub(crate) fn new() -> Result<Self, Error> {
        let mut store = responses();
        let available = store
            .responses
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::ResourceExhausted)?;
        let handle = new_handle()?;
        *available = Some(Response {
            handle,
            bytes: None,
        });
        Ok(Self(Some(handle)))
    }

    pub(crate) fn publish(mut self, bytes: ProtectedProtobuf) -> Result<i64, Error> {
        if bytes.as_slice().len() > MAX_ABI_BYTES {
            return Err(Error::SizeLimit);
        }
        let handle = self.0.ok_or(Error::InternalFailure)?;
        let mut store = responses();
        let slot = pending(&mut store, handle).ok_or(Error::InternalFailure)?;
        *slot = Some(Response {
            handle,
            bytes: Some(bytes),
        });
        self.0 = None;
        Ok(handle)
    }
}

impl Drop for ResponseReservation {
    fn drop(&mut self) {
        if let Some(handle) = self.0
            && let Some(slot) = pending(&mut responses(), handle)
        {
            *slot = None;
        }
    }
}

fn pending(store: &mut Store, handle: i64) -> Option<&mut Option<Response>> {
    store.responses.iter_mut().find(|slot| {
        slot.as_ref()
            .is_some_and(|response| response.handle == handle && response.bytes.is_none())
    })
}

fn with_response<R>(handle: i64, run: impl FnOnce(&[u8]) -> Result<R, Error>) -> Result<R, Error> {
    let store = responses();
    let response = store
        .responses
        .iter()
        .flatten()
        .find(|response| response.handle == handle)
        .and_then(|response| response.bytes.as_ref())
        .ok_or(Error::InvalidHandle)?;
    run(response.as_slice())
}

pub(crate) fn length(handle: i64) -> Result<i64, Error> {
    with_response(handle, |bytes| {
        i64::try_from(bytes.len()).map_err(|_| Error::SizeLimit)
    })
}

pub(crate) fn copy(handle: i64, output: &mut [u8]) -> Result<i64, Error> {
    with_response(handle, |bytes| {
        let destination = output.get_mut(..bytes.len()).ok_or(Error::BufferTooSmall)?;
        let written = i64::try_from(bytes.len()).map_err(|_| Error::SizeLimit)?;
        destination.copy_from_slice(bytes);
        Ok(written)
    })
}

#[cfg(feature = "jni")]
pub(crate) fn copy_for_jni(handle: i64, capacity: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    with_response(handle, |bytes| {
        if bytes.len() > capacity {
            return Err(Error::BufferTooSmall);
        }
        let mut copy = Zeroizing::new(Vec::new());
        copy.try_reserve_exact(bytes.len())
            .map_err(|_| Error::ResourceExhausted)?;
        copy.extend_from_slice(bytes);
        Ok(copy)
    })
}

pub(crate) fn release(handle: i64) -> Result<i64, Error> {
    let mut store = responses();
    let slot = store
        .responses
        .iter_mut()
        .find(|slot| {
            slot.as_ref()
                .is_some_and(|response| response.handle == handle && response.bytes.is_some())
        })
        .ok_or(Error::InvalidHandle)?;
    let removed = slot.take();
    drop(store);
    drop(removed);
    Ok(0)
}
