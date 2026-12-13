// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_proximity::{SessionControl, SessionInterruption};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// One-way cancellation for a native reader invocation.
/// The embedding application may share the signal with a lifecycle thread.
#[derive(Default)]
pub struct NativeCancellation {
    cancelled: AtomicBool,
}

impl NativeCancellation {
    /// Permanently cancel the operation associated with this signal.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

/// Monotonic deadline and cancellation for an off-UI native reader worker.
/// Poll the supplied native control function while waiting for platform I/O.
/// The embedding adapter also owns physical cancellation and wakeup.
pub struct NativeSessionControl<'a> {
    cancellation: &'a NativeCancellation,
    deadline: Instant,
}

impl<'a> NativeSessionControl<'a> {
    /// Use an absolute monotonic deadline from the caller.
    #[must_use]
    pub const fn until(cancellation: &'a NativeCancellation, deadline: Instant) -> Self {
        Self {
            cancellation,
            deadline,
        }
    }

    /// Start a timeout at the worker's current monotonic time.
    /// # Errors
    /// Returns `ClockUnavailable` when the deadline is not representable.
    pub fn with_timeout(
        cancellation: &'a NativeCancellation,
        timeout: Duration,
    ) -> Result<Self, SessionInterruption> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(SessionInterruption::ClockUnavailable)?;
        Ok(Self::until(cancellation, deadline))
    }
}

impl SessionControl for NativeSessionControl<'_> {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        if self.cancellation.cancelled.load(Ordering::Acquire) {
            return Err(SessionInterruption::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(SessionInterruption::Deadline);
        }
        Ok(())
    }
}
