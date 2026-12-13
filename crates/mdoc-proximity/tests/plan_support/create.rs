// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "synthetic native factory fault injection is shared by plan tests"
)]
use crate::session_support::Native;
use mdoc_core::ProximityEngagementContext;
use mdoc_proximity::{
    NativeTransportFactory, ProximityTransportError, ReaderBleRole, ReaderTransportPlan,
    SessionControl,
};
use std::{cell::Cell, rc::Rc};
use zeroize::ZeroizeOnDrop;

#[derive(Clone, Copy)]
pub enum Expected {
    Nfc { command: u32, response: u32 },
    Ble(ReaderBleRole),
}
pub struct Factory<'a> {
    pub native: Option<Native>,
    pub calls: Rc<Cell<usize>>,
    pub error: Option<ProximityTransportError>,
    pub panic: bool,
    pub context: &'a ProximityEngagementContext<'a>,
    pub expected: Expected,
}
impl<'a> Factory<'a> {
    pub fn new(
        native: Native,
        context: &'a ProximityEngagementContext<'a>,
        expected: Expected,
    ) -> Self {
        Self {
            native: Some(native),
            calls: Rc::new(Cell::new(0)),
            error: None,
            panic: false,
            context,
            expected,
        }
    }
}
// Only synthetic ciphertext and borrowed test inputs are retained; native production
// factories must not retain a session plan or credential buffers after preparation.
impl ZeroizeOnDrop for Factory<'_> {}
impl NativeTransportFactory for Factory<'_> {
    type Transport = Native;
    fn prepare(
        &mut self,
        plan: &ReaderTransportPlan<'_>,
        _: &mut dyn SessionControl,
    ) -> Result<Native, ProximityTransportError> {
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(ProximityTransportError::InvalidMessage)?,
        );
        assert!(core::ptr::eq(plan.context(), self.context));
        match (plan, self.expected) {
            (ReaderTransportPlan::Nfc(nfc), Expected::Nfc { command, response }) => {
                assert_eq!(nfc.exchange().command_data_bytes(), command);
                assert_eq!(nfc.exchange().response_data_bytes(), response);
            }
            (ReaderTransportPlan::BleGatt(ble), Expected::Ble(role)) => {
                assert_eq!(ble.role(), role)
            }
            _ => return Err(ProximityTransportError::InvalidMessage),
        }
        let native = self
            .native
            .take()
            .ok_or(ProximityTransportError::Unavailable)?;
        if self.panic {
            interrupt();
        }
        if let Some(error) = self.error {
            return Err(error);
        }
        Ok(native)
    }
}
#[allow(
    clippy::panic,
    reason = "test-only factory interruption verifies protected derivation and native handle cleanup"
)]
fn interrupt() {
    panic!("synthetic preparation interruption");
}
