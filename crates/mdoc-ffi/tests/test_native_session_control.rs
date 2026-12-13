// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native reader worker cancellation and deadline regressions.

#![cfg(all(feature = "native-transport", not(target_family = "wasm")))]

use std::time::{Duration, Instant};

use mdoc_proximity::{SessionControl, SessionInterruption};
use reallyme_mdoc_reader_ffi::{NativeCancellation, NativeSessionControl};

#[test]
fn native_worker_observes_one_way_cancellation_from_another_thread()
-> Result<(), SessionInterruption> {
    let cancellation = NativeCancellation::default();
    let mut control = NativeSessionControl::with_timeout(&cancellation, Duration::from_secs(60))?;
    assert_eq!(control.check(), Ok(()));
    assert!(std::thread::scope(|scope| scope.spawn(|| cancellation.cancel()).join()).is_ok());
    assert_eq!(control.check(), Err(SessionInterruption::Cancelled));
    assert_eq!(control.check(), Err(SessionInterruption::Cancelled));
    Ok(())
}

#[test]
fn monotonic_deadline_is_expired_at_its_boundary() -> Result<(), SessionInterruption> {
    let cancellation = NativeCancellation::default();
    let mut absolute = NativeSessionControl::until(&cancellation, Instant::now());
    let mut relative = NativeSessionControl::with_timeout(&cancellation, Duration::ZERO)?;
    assert_eq!(absolute.check(), Err(SessionInterruption::Deadline));
    assert_eq!(relative.check(), Err(SessionInterruption::Deadline));
    cancellation.cancel();
    assert_eq!(absolute.check(), Err(SessionInterruption::Cancelled));
    Ok(())
}
