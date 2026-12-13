// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Owned synthetic channel bridging the actual native callback ABI to a holder.
#![allow(
    unsafe_code,
    reason = "exercise callback pointer ownership with synthetic worker-local contexts"
)]
use crate::exchange::{self, Events, Factory, HolderAction, TestError};
use core::ffi::c_void;
use mdoc_proximity::{
    ChannelClose, NativeTransportFactory, ProximityTransport, ReaderTransportPlan, SessionControl,
    SessionInterruption, SessionTransportEvent,
};
use reallyme_mdoc_reader_ffi::{
    NativeCallbackFactoryV1, NativeCloseDisposition, NativeNfcPlanV1, NativeOperationControlV1,
    NativeTransportCallbacksV1, NativeTransportStatus,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

#[derive(Clone, Copy, PartialEq)]
pub enum Fault {
    None,
    ReceiveDisconnected,
    SendUncertain,
    CloseFailure,
    ReceiveUnavailable,
}

struct Context<'a> {
    plan: &'a ReaderTransportPlan<'a>,
    channel: Option<exchange::Holder<'a>>,
    action: HolderAction,
    events: Rc<RefCell<Events>>,
    fault: Fault,
    destructions: Rc<Cell<u32>>,
}
impl Drop for Context<'_> {
    fn drop(&mut self) {
        // An exhausted diagnostic counter cannot masquerade as one destruction.
        if let Some(count) = self.destructions.get().checked_add(1) {
            self.destructions.set(count);
        } else {
            self.destructions.set(u32::MAX);
        }
    }
}
struct Control<'a>(&'a NativeOperationControlV1);
impl SessionControl for Control<'_> {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        // SAFETY: The caller borrows this controller only for its synchronous callback.
        match unsafe { (self.0.check)(self.0.context) } {
            code if code == NativeTransportStatus::Ok as i32 => Ok(()),
            code if code == NativeTransportStatus::Cancelled as i32 => {
                Err(SessionInterruption::Cancelled)
            }
            code if code == NativeTransportStatus::TimedOut as i32 => {
                Err(SessionInterruption::Deadline)
            }
            _ => Err(SessionInterruption::ClockUnavailable),
        }
    }
}
fn contained(run: impl FnOnce() -> Result<(), ()>) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(Ok(())) => NativeTransportStatus::Ok as i32,
        _ => NativeTransportStatus::InvalidMessage as i32,
    }
}
unsafe fn context<'a>(pointer: *mut c_void) -> Result<&'a mut Context<'a>, ()> {
    // SAFETY: adopt transfers one Box<Context> to exactly this callback table. The
    // native owner serializes callbacks on the worker and calls destroy once.
    unsafe { pointer.cast::<Context<'a>>().as_mut() }.ok_or(())
}
unsafe fn control<'a>(pointer: *const NativeOperationControlV1) -> Result<Control<'a>, ()> {
    // SAFETY: The native callback caller retains the initialized controller through
    // this synchronous call; this fixture neither stores nor shares its pointer.
    unsafe { pointer.as_ref() }.map(Control).ok_or(())
}
unsafe extern "C" fn prepare(
    pointer: *mut c_void,
    plan: *const NativeNfcPlanV1,
    controller: *const NativeOperationControlV1,
) -> i32 {
    contained(|| {
        // SAFETY: Every pointer is supplied by the actual scoped native adapter; this
        // callback retains no range or controller beyond the call.
        let context = unsafe { context(pointer) }?;
        let mut control = unsafe { control(controller) }?;
        if plan.is_null() || context.channel.is_some() {
            return Err(());
        }
        context.channel = Some(
            Factory {
                context: context.plan.context(),
                action: context.action,
                events: Rc::clone(&context.events),
            }
            .prepare(context.plan, &mut control)
            .map_err(|_| ())?,
        );
        Ok(())
    })
}
unsafe extern "C" fn open(
    pointer: *mut c_void,
    controller: *const NativeOperationControlV1,
) -> i32 {
    contained(|| {
        // SAFETY: The actual adapter supplies the same live worker-local context and a
        // borrowed controller. No callback or mutable borrow escapes this scope.
        unsafe { context(pointer) }?
            .channel
            .as_mut()
            .ok_or(())?
            .open(&mut unsafe { control(controller) }?)
            .map_err(|_| ())
    })
}
unsafe extern "C" fn send(
    pointer: *mut c_void,
    bytes: *const u8,
    length: usize,
    controller: *const NativeOperationControlV1,
) -> i32 {
    let mut uncertain = false;
    let result = contained(|| {
        if bytes.is_null() || length == 0 {
            return Err(());
        }
        // SAFETY: The native adapter owns an initialized immutable message of length
        // bytes. This fixture reads it synchronously and never stores the borrowed range.
        let input = unsafe { core::slice::from_raw_parts(bytes, length) };
        // SAFETY: The context and controller retain their unique worker-local owners.
        let context = unsafe { context(pointer) }?;
        context
            .channel
            .as_mut()
            .ok_or(())?
            .send(input, &mut unsafe { control(controller) }?)
            .map_err(|_| ())?;
        // The holder has received the request. Report uncertainty afterward to
        // prove that the reader never retries a potentially delivered request.
        uncertain = context.fault == Fault::SendUncertain;
        Ok(())
    });
    if result == NativeTransportStatus::Ok as i32 && uncertain {
        NativeTransportStatus::DeliveryUnknown as i32
    } else {
        result
    }
}
unsafe extern "C" fn receive(
    pointer: *mut c_void,
    bytes: *mut u8,
    capacity: usize,
    written: *mut usize,
    controller: *const NativeOperationControlV1,
) -> i32 {
    let mut fault = Fault::None;
    let result = contained(|| {
        if bytes.is_null() || written.is_null() {
            return Err(());
        }
        // SAFETY: The context/controller are live and unique for this worker call.
        let context = unsafe { context(pointer) }?;
        fault = context.fault;
        let event = context
            .channel
            .as_mut()
            .ok_or(())?
            .receive(&mut unsafe { control(controller) }?)
            .map_err(|_| ())?;
        let SessionTransportEvent::Message(message) = event else {
            return Err(());
        };
        if message.as_slice().len() > capacity {
            return Err(());
        }
        // SAFETY: The adapter provides an exclusive initialized output allocation with
        // at least capacity bytes. The protected message owns a disjoint input range.
        unsafe {
            core::ptr::copy_nonoverlapping(
                message.as_slice().as_ptr(),
                bytes,
                message.as_slice().len(),
            );
            *written = message.as_slice().len();
        }
        Ok(())
    });
    if result != NativeTransportStatus::Ok as i32 {
        return result;
    }
    // A complete candidate has been written into Rust's staging buffer. A late
    // platform failure must discard it even when the credential itself is valid.
    match fault {
        Fault::ReceiveDisconnected => NativeTransportStatus::Disconnected as i32,
        Fault::ReceiveUnavailable => NativeTransportStatus::Unavailable as i32,
        _ => result,
    }
}
unsafe extern "C" fn close(pointer: *mut c_void, disposition: u32) -> i32 {
    let mut fail_close = false;
    let result = contained(|| {
        // SAFETY: The adapter serializes close after I/O and before unique destruction.
        let context = unsafe { context(pointer) }?;
        fail_close = context.fault == Fault::CloseFailure;
        context
            .channel
            .as_mut()
            .ok_or(())?
            .close(match disposition {
                code if code == NativeCloseDisposition::Graceful as u32 => ChannelClose::Graceful,
                code if code == NativeCloseDisposition::Abort as u32 => ChannelClose::Abort,
                _ => return Err(()),
            })
            .map_err(|_| ())
    });
    if result == NativeTransportStatus::Ok as i32 && fail_close {
        NativeTransportStatus::CloseFailed as i32
    } else {
        result
    }
}
unsafe extern "C" fn destroy(pointer: *mut c_void) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !pointer.is_null() {
            // SAFETY: Successful adopt transferred this exact Box once. Native destruction
            // is linear and happens before the borrowed acquisition/plan owners disappear.
            drop(unsafe { Box::from_raw(pointer.cast::<Context<'_>>()) });
        }
    }));
}
pub fn factory<'a>(
    plan: &'a ReaderTransportPlan<'a>,
    action: HolderAction,
    events: Rc<RefCell<Events>>,
) -> Result<NativeCallbackFactoryV1, TestError> {
    factory_with_fault(plan, action, events, Fault::None, Rc::new(Cell::new(0)))
}

pub fn factory_with_fault<'a>(
    plan: &'a ReaderTransportPlan<'a>,
    action: HolderAction,
    events: Rc<RefCell<Events>>,
    fault: Fault,
    destructions: Rc<Cell<u32>>,
) -> Result<NativeCallbackFactoryV1, TestError> {
    let context = Box::into_raw(Box::new(Context {
        plan,
        channel: None,
        action,
        events,
        fault,
        destructions,
    }))
    .cast();
    // SAFETY: Every callback agrees on the uniquely transferred Box type and worker
    // lifetime. All foreign callbacks contain panics and retain no borrowed buffers.
    let result = unsafe {
        NativeCallbackFactoryV1::adopt(NativeTransportCallbacksV1 {
            context,
            prepare_ble: None,
            prepare_nfc: Some(prepare),
            open: Some(open),
            send: Some(send),
            receive: Some(receive),
            close: Some(close),
            destroy: Some(destroy),
        })
    };
    match result {
        Ok(factory) => Ok(factory),
        Err(_) => {
            // SAFETY: Failed adoption leaves ownership with this caller.
            unsafe { destroy(context) };
            Err(TestError::Fixture)
        }
    }
}
