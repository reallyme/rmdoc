// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{NativeOperationControlV1, NativeTransportStatus};
use core::{
    cell::{Cell, RefCell},
    ffi::c_void,
};
use mdoc_proximity::{SessionControl, SessionInterruption};
use std::panic::{AssertUnwindSafe, catch_unwind};

struct CallbackControl<'a> {
    controller: RefCell<&'a mut dyn SessionControl>,
    failed: Cell<Option<SessionInterruption>>,
}

pub(crate) fn with_control(
    control: &mut dyn SessionControl,
    run: impl FnOnce(&NativeOperationControlV1) -> i32,
) -> i32 {
    let borrowed = CallbackControl {
        controller: RefCell::new(control),
        failed: Cell::new(None),
    };
    let result = run(&NativeOperationControlV1 {
        context: core::ptr::from_ref(&borrowed).cast_mut().cast(),
        check,
    });
    // A native callback may detect cancellation and still report success while
    // its worker finishes. A failed poll suppresses that success or peer end.
    // Preserve explicit delivery failures so uncertain sends remain visible.
    match borrowed.failed.get() {
        Some(reason) if result >= 0 => interruption_status(reason),
        _ => result,
    }
}

unsafe extern "C" fn check(context: *mut c_void) -> i32 {
    // SAFETY: Only a synchronous callback on this worker may use this pointer.
    // with_control owns the typed context until that callback returns. Shared
    // access allows the controller to reject reentrancy without aliasing &mut.
    let Some(control) = (unsafe { context.cast::<CallbackControl<'_>>().as_ref() }) else {
        return NativeTransportStatus::Unavailable.code();
    };
    if let Some(reason) = control.failed.get() {
        return interruption_status(reason);
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        control
            .controller
            .try_borrow_mut()
            .map_err(|_| SessionInterruption::ClockUnavailable)?
            .check()
    }));
    let interruption = match result {
        Ok(result) => result.err(),
        Err(payload) => {
            // A foreign boundary must contain even an opaque panic payload
            // whose destructor could itself unwind.
            core::mem::forget(payload);
            Some(SessionInterruption::ClockUnavailable)
        }
    };
    let failure = control.failed.get().or(interruption);
    control.failed.set(failure);
    failure.map_or(NativeTransportStatus::Ok.code(), interruption_status)
}

fn interruption_status(reason: SessionInterruption) -> i32 {
    match reason {
        SessionInterruption::Cancelled => NativeTransportStatus::Cancelled.code(),
        SessionInterruption::Deadline => NativeTransportStatus::TimedOut.code(),
        SessionInterruption::ClockUnavailable => NativeTransportStatus::Unavailable.code(),
    }
}
