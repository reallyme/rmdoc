// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Foreign callback status, byte bounds and linear ownership tests.
#![cfg(feature = "native-transport")]
#![allow(
    unsafe_code,
    reason = "exercise the versioned ABI with synthetic owned contexts"
)]

use core::ffi::c_void;
use mdoc_core::{
    HandoverCapture, IsoEncodingProfile, UnverifiedDeviceEngagement, match_proximity_engagement,
};
use mdoc_proximity::{
    BleGattReaderPlan, ChannelClose, MAX_SESSION_MESSAGE_BYTES, NativeBleCapabilities,
    NativeBleCarrier, NativeBleUuidSource, NativeNfcCapabilities, NativeTransportFactory,
    NfcReaderPlan, ProximityTransport, ProximityTransportError, ReaderBleRole, ReaderTransportPlan,
    SessionControl, SessionInterruption, SessionTransportEvent,
};
use reallyme_mdoc_reader_ffi::{
    NativeBlePlanV1, NativeCallbackFactoryV1, NativeCloseDisposition, NativeNfcPlanV1,
    NativeOperationControlV1, NativeTransportCallbacksV1, NativeTransportSetupErrorReason,
    NativeTransportStatus as Status,
};
use std::{cell::RefCell, rc::Rc};
use thiserror::Error;

const PAYLOAD: &[u8] = b"\xa1\x64data\x41\x04";
const UUID: [u8; 16] = [
    0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x92, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78,
];

#[derive(Debug, Error)]
enum TestError {
    #[error("fixture wire construction failed")]
    Wire(#[from] mdoc_core::ReaderError),
    #[error("fixture NFC configuration failed")]
    Nfc(#[from] mdoc_proximity::NfcError),
    #[error("fixture BLE configuration failed")]
    Ble(#[from] mdoc_proximity::BleError),
    #[error("fixture transport plan failed")]
    Plan(#[from] mdoc_proximity::TransportPlanError),
    #[error("fixture callback setup failed")]
    Context(#[from] NativeTransportSetupErrorReason),
    #[error("fixture native transport failed")]
    Native(ProximityTransportError),
    #[error("required fixture data is absent")]
    Fixture,
}

impl From<ProximityTransportError> for TestError {
    fn from(error: ProximityTransportError) -> Self {
        Self::Native(error)
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Event {
    Nfc(u32, u32, u32),
    Ble(u32, [u8; 16], [u8; 4], [u8; 16]),
    Open,
    Send(usize),
    Receive(usize),
    Close(u32),
    Destroy,
}

struct Script {
    events: Rc<RefCell<Vec<Event>>>,
    prepare: i32,
    open: i32,
    send: i32,
    receive: i32,
    written: usize,
    close: i32,
    ignore_send_control: bool,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            events: Rc::default(),
            prepare: Status::Ok as i32,
            open: Status::Ok as i32,
            send: Status::Ok as i32,
            receive: Status::Ok as i32,
            written: PAYLOAD.len(),
            close: Status::Ok as i32,
            ignore_send_control: false,
        }
    }
}

impl Script {
    fn table(self) -> NativeTransportCallbacksV1 {
        NativeTransportCallbacksV1 {
            context: Box::into_raw(Box::new(self)).cast(),
            prepare_ble: Some(prepare_ble),
            prepare_nfc: Some(prepare_nfc),
            open: Some(open),
            send: Some(send),
            receive: Some(receive),
            close: Some(close),
            destroy: Some(destroy),
        }
    }

    fn adopt(self) -> Result<NativeCallbackFactoryV1, TestError> {
        let table = self.table();
        let context = table.context;
        // SAFETY: table carries a unique Box and all callbacks use that same type.
        match unsafe { NativeCallbackFactoryV1::adopt(table) } {
            Ok(factory) => Ok(factory),
            Err(error) => {
                // SAFETY: ownership transfers only on success.
                unsafe { destroy(context) };
                Err(error.into())
            }
        }
    }
}

unsafe extern "C" fn prepare_nfc(
    context: *mut c_void,
    plan: *const NativeNfcPlanV1,
    control: *const NativeOperationControlV1,
) -> i32 {
    // SAFETY: the worker keeps the typed arguments alive throughout the call.
    let (script, plan) = unsafe { (&*context.cast::<Script>(), &*plan) };
    script.events.borrow_mut().push(Event::Nfc(
        plan.command_data_bytes,
        plan.response_data_bytes,
        plan.extended_length,
    ));
    // SAFETY: the control and context are valid on this worker until return.
    let readiness = unsafe { poll(control) };
    if readiness == Status::Ok as i32 {
        script.prepare
    } else {
        readiness
    }
}

unsafe extern "C" fn prepare_ble(
    context: *mut c_void,
    plan: *const NativeBlePlanV1,
    _: *const NativeOperationControlV1,
) -> i32 {
    // SAFETY: both borrows are valid for this synthetic callback only.
    let (script, plan) = unsafe { (&*context.cast::<Script>(), &*plan) };
    script.events.borrow_mut().push(Event::Ble(
        plan.role,
        plan.service,
        [
            plan.state[3],
            plan.outgoing[3],
            plan.incoming[3],
            plan.ident_characteristic[3],
        ],
        plan.ident,
    ));
    script.prepare
}

unsafe extern "C" fn open(context: *mut c_void, control: *const NativeOperationControlV1) -> i32 {
    // SAFETY: the uniquely adopted Script is live and control stays on the worker.
    let (script, readiness) = unsafe { (&*context.cast::<Script>(), poll(control)) };
    script.events.borrow_mut().push(Event::Open);
    if readiness == Status::Ok as i32 {
        script.open
    } else {
        readiness
    }
}

unsafe extern "C" fn send(
    context: *mut c_void,
    _: *const u8,
    length: usize,
    control: *const NativeOperationControlV1,
) -> i32 {
    // SAFETY: the uniquely adopted Script is live and control stays on the worker.
    let (script, readiness) = unsafe { (&*context.cast::<Script>(), poll(control)) };
    script.events.borrow_mut().push(Event::Send(length));
    if readiness == Status::Ok as i32 || script.ignore_send_control {
        script.send
    } else {
        readiness
    }
}

unsafe extern "C" fn receive(
    context: *mut c_void,
    destination: *mut u8,
    capacity: usize,
    written: *mut usize,
    _: *const NativeOperationControlV1,
) -> i32 {
    // SAFETY: the worker gives live exclusive output pointers and the owned Script.
    let script = unsafe { &*context.cast::<Script>() };
    script.events.borrow_mut().push(Event::Receive(capacity));
    if capacity >= PAYLOAD.len() {
        // SAFETY: the source is static and the checked destination has room.
        unsafe {
            core::ptr::copy_nonoverlapping(PAYLOAD.as_ptr(), destination, PAYLOAD.len());
        }
    }
    // SAFETY: the exclusive length output is writable for the whole call.
    unsafe { *written = script.written };
    script.receive
}

unsafe extern "C" fn close(context: *mut c_void, mode: u32) -> i32 {
    // SAFETY: the adopting owner has not called destroy.
    let script = unsafe { &*context.cast::<Script>() };
    script.events.borrow_mut().push(Event::Close(mode));
    script.close
}

unsafe extern "C" fn destroy(context: *mut c_void) {
    // SAFETY: each Box::into_raw context is recovered exactly once.
    let script = unsafe { Box::from_raw(context.cast::<Script>()) };
    script.events.borrow_mut().push(Event::Destroy);
}

unsafe fn poll(control: *const NativeOperationControlV1) -> i32 {
    // SAFETY: the worker owns this control through the synchronous callback.
    let control = unsafe { &*control };
    unsafe { (control.check)(control.context) }
}

struct Control(Option<SessionInterruption>);
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        self.0.map_or(Ok(()), Err)
    }
}

#[test]
fn adopts_once_and_preserves_native_nfc_limits_and_bytes() -> Result<(), TestError> {
    with_nfc(|plan| {
        let script = Script::default();
        let trace = Rc::clone(&script.events);
        let mut factory = script.adopt()?;
        let mut control = Control(None);
        let mut channel = factory.prepare(plan, &mut control)?;
        assert_eq!(
            factory.prepare(plan, &mut control).err(),
            Some(ProximityTransportError::Unavailable)
        );
        assert_eq!(
            channel.send(PAYLOAD, &mut control),
            Err(ProximityTransportError::Disconnected)
        );
        channel.open(&mut control)?;
        channel.send(PAYLOAD, &mut control)?;
        let SessionTransportEvent::Message(message) = channel.receive(&mut control)? else {
            return Err(TestError::Fixture);
        };
        assert_eq!(message.as_slice(), PAYLOAD);
        channel.close(ChannelClose::Graceful)?;
        channel.close(ChannelClose::Abort)?;
        drop(channel);
        assert_eq!(
            *trace.borrow(),
            [
                Event::Nfc(127, 128, 0),
                Event::Open,
                Event::Send(PAYLOAD.len()),
                Event::Receive(MAX_SESSION_MESSAGE_BYTES),
                Event::Close(NativeCloseDisposition::Graceful as u32),
                Event::Destroy
            ]
        );
        Ok(())
    })
}

#[test]
fn terminal_status_and_invalid_counts_never_resume_delivery() -> Result<(), TestError> {
    for (receive_status, written, expected) in [
        (
            Status::Unspecified as i32,
            PAYLOAD.len(),
            Some(ProximityTransportError::InvalidMessage),
        ),
        (
            Status::Ok as i32,
            0,
            Some(ProximityTransportError::InvalidMessage),
        ),
        (
            Status::Ok as i32,
            usize::MAX,
            Some(ProximityTransportError::InvalidMessage),
        ),
        (
            Status::PeerEnd as i32,
            1,
            Some(ProximityTransportError::InvalidMessage),
        ),
        (
            89,
            PAYLOAD.len(),
            Some(ProximityTransportError::InvalidMessage),
        ),
        (Status::PeerEnd as i32, 0, None),
    ] {
        with_nfc(|plan| {
            let script = Script {
                receive: receive_status,
                written,
                ..Script::default()
            };
            let trace = Rc::clone(&script.events);
            let mut control = Control(None);
            let mut factory = script.adopt()?;
            let mut channel = factory.prepare(plan, &mut control)?;
            channel.open(&mut control)?;
            let result = channel.receive(&mut control);
            if let Some(error) = expected {
                assert_eq!(result.err(), Some(error));
            } else {
                assert!(matches!(result, Ok(SessionTransportEvent::PeerEnd)));
            }
            assert_eq!(
                channel.send(PAYLOAD, &mut control),
                Err(ProximityTransportError::Disconnected)
            );
            channel.close(ChannelClose::Graceful)?;
            drop(channel);
            assert!(trace.borrow().ends_with(&[
                Event::Close(if expected.is_none() {
                    NativeCloseDisposition::Graceful as u32
                } else {
                    NativeCloseDisposition::Abort as u32
                }),
                Event::Destroy
            ]));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn unspecified_callback_status_never_completes_an_operation() -> Result<(), TestError> {
    enum Operation {
        Prepare,
        Open,
        Send,
        Close,
    }
    for operation in [
        Operation::Prepare,
        Operation::Open,
        Operation::Send,
        Operation::Close,
    ] {
        with_nfc(|plan| {
            let mut script = Script::default();
            match operation {
                Operation::Prepare => script.prepare = Status::Unspecified as i32,
                Operation::Open => script.open = Status::Unspecified as i32,
                Operation::Send => script.send = Status::Unspecified as i32,
                Operation::Close => script.close = Status::Unspecified as i32,
            }
            let trace = Rc::clone(&script.events);
            let mut factory = script.adopt()?;
            let mut control = Control(None);
            let result = factory.prepare(plan, &mut control);
            if matches!(operation, Operation::Prepare) {
                assert_eq!(result.err(), Some(ProximityTransportError::InvalidMessage));
                assert!(trace.borrow().ends_with(&[
                    Event::Close(NativeCloseDisposition::Abort as u32),
                    Event::Destroy,
                ]));
                return Ok(());
            }
            let mut channel = result?;
            if matches!(operation, Operation::Open) {
                assert_eq!(
                    channel.open(&mut control),
                    Err(ProximityTransportError::InvalidMessage)
                );
            } else {
                channel.open(&mut control)?;
                if matches!(operation, Operation::Send) {
                    assert_eq!(
                        channel.send(PAYLOAD, &mut control),
                        Err(ProximityTransportError::InvalidMessage)
                    );
                } else {
                    assert_eq!(
                        channel.close(ChannelClose::Graceful),
                        Err(ProximityTransportError::CloseFailed)
                    );
                }
            }
            assert_eq!(
                channel.send(PAYLOAD, &mut control),
                Err(ProximityTransportError::Disconnected)
            );
            drop(channel);
            assert_eq!(
                trace
                    .borrow()
                    .iter()
                    .filter(|event| matches!(event, Event::Destroy))
                    .count(),
                1
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn uncertain_send_and_failed_close_each_get_one_attempt() -> Result<(), TestError> {
    with_nfc(|plan| {
        let script = Script {
            send: Status::DeliveryUnknown as i32,
            close: Status::CloseFailed as i32,
            ..Script::default()
        };
        let trace = Rc::clone(&script.events);
        let mut factory = script.adopt()?;
        let mut control = Control(None);
        let mut channel = factory.prepare(plan, &mut control)?;
        channel.open(&mut control)?;
        assert_eq!(
            channel.send(PAYLOAD, &mut control),
            Err(ProximityTransportError::DeliveryUnknown)
        );
        assert_eq!(
            channel.receive(&mut control).err(),
            Some(ProximityTransportError::Disconnected)
        );
        assert_eq!(
            channel.send(PAYLOAD, &mut control),
            Err(ProximityTransportError::Disconnected)
        );
        assert_eq!(
            channel.close(ChannelClose::Graceful),
            Err(ProximityTransportError::CloseFailed)
        );
        drop(channel);
        assert_eq!(
            *trace.borrow(),
            [
                Event::Nfc(127, 128, 0),
                Event::Open,
                Event::Send(PAYLOAD.len()),
                Event::Close(NativeCloseDisposition::Abort as u32),
                Event::Destroy
            ]
        );
        Ok(())
    })
}

#[test]
fn a_failed_poll_prevents_success_even_if_the_callback_reports_delivery() -> Result<(), TestError> {
    with_nfc(|plan| {
        let script = Script {
            ignore_send_control: true,
            ..Script::default()
        };
        let trace = Rc::clone(&script.events);
        let mut factory = script.adopt()?;
        let mut control = Control(None);
        let mut channel = factory.prepare(plan, &mut control)?;
        channel.open(&mut control)?;
        control.0 = Some(SessionInterruption::Cancelled);
        assert_eq!(
            channel.send(PAYLOAD, &mut control),
            Err(ProximityTransportError::Cancelled)
        );
        drop(channel);
        assert!(trace.borrow().ends_with(&[
            Event::Send(PAYLOAD.len()),
            Event::Close(NativeCloseDisposition::Abort as u32),
            Event::Destroy
        ]));
        Ok(())
    })
}

#[test]
fn adoption_preparation_and_interruption_release_the_correct_owner() -> Result<(), TestError> {
    let script = Script::default();
    let trace = Rc::clone(&script.events);
    let mut table = script.table();
    let context = table.context;
    table.receive = None;
    // SAFETY: the box remains live when adoption refuses the incomplete table.
    let rejected = unsafe { NativeCallbackFactoryV1::adopt(table) };
    assert_eq!(
        rejected.err(),
        Some(NativeTransportSetupErrorReason::MissingCallback)
    );
    assert!(trace.borrow().is_empty());
    // SAFETY: the input table was rejected and Rust never took ownership.
    unsafe { destroy(context) };
    assert_eq!(*trace.borrow(), [Event::Destroy]);

    let script = Script::default();
    let trace = Rc::clone(&script.events);
    drop(script.adopt()?);
    assert_eq!(*trace.borrow(), [Event::Destroy]);

    for (stop, error) in [
        (
            SessionInterruption::Cancelled,
            ProximityTransportError::Cancelled,
        ),
        (
            SessionInterruption::Deadline,
            ProximityTransportError::TimedOut,
        ),
        (
            SessionInterruption::ClockUnavailable,
            ProximityTransportError::Unavailable,
        ),
    ] {
        with_nfc(|plan| {
            let script = Script::default();
            let trace = Rc::clone(&script.events);
            let mut factory = script.adopt()?;
            assert_eq!(
                factory.prepare(plan, &mut Control(Some(stop))).err(),
                Some(error)
            );
            assert_eq!(
                *trace.borrow(),
                [
                    Event::Nfc(127, 128, 0),
                    Event::Close(NativeCloseDisposition::Abort as u32),
                    Event::Destroy
                ]
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn projects_the_ble_roles_and_original_key_ident() -> Result<(), TestError> {
    let engagement = UnverifiedDeviceEngagement::parse::<1024>(
        include_bytes!("../../../fuzz/seeds/device_engagement/nfc-root"),
        IsoEncodingProfile::Iso2021,
    )?;
    let capture = HandoverCapture::nfc_static(b"synthetic select")?;
    let handover = capture.encode::<1024>()?;
    let handover = handover.view(IsoEncodingProfile::Iso2021)?;
    let context = match_proximity_engagement(&engagement, &capture, &handover)?;
    let carrier = NativeBleCarrier::new(true, true, &UUID, NativeBleUuidSource::Select)?;
    for (role, mode, characteristics, ident) in [
        (ReaderBleRole::CentralClient, 1, [1, 2, 3, 0], [0; 16]),
        (
            ReaderBleRole::PeripheralServer,
            2,
            [5, 7, 6, 8],
            [
                0xd5, 0x02, 0xf1, 0x75, 0x8c, 0xcc, 0x6d, 0x47, 0x42, 0xba, 0xd2, 0x90, 0x0d, 0x05,
                0x96, 0x77,
            ],
        ),
    ] {
        let plan = BleGattReaderPlan::from_native_handover(
            &context,
            &carrier,
            role,
            NativeBleCapabilities::new(true, true),
        )?;
        let script = Script::default();
        let trace = Rc::clone(&script.events);
        let mut factory = script.adopt()?;
        let channel = factory.prepare(&ReaderTransportPlan::BleGatt(&plan), &mut Control(None))?;
        drop(channel);
        assert_eq!(
            *trace.borrow(),
            [
                Event::Ble(mode, UUID, characteristics, ident),
                Event::Close(NativeCloseDisposition::Abort as u32),
                Event::Destroy
            ]
        );
    }
    Ok(())
}

fn with_nfc(
    run: impl FnOnce(&ReaderTransportPlan<'_>) -> Result<(), TestError>,
) -> Result<(), TestError> {
    let engagement = UnverifiedDeviceEngagement::parse::<1024>(
        include_bytes!("../../../fuzz/seeds/device_engagement/qr-root"),
        IsoEncodingProfile::Iso2021,
    )?;
    let capture = HandoverCapture::qr();
    let handover = capture.encode::<1024>()?;
    let handover = handover.view(IsoEncodingProfile::Iso2021)?;
    let context = match_proximity_engagement(&engagement, &capture, &handover)?;
    let methods = engagement.retrieval_methods().ok_or(TestError::Fixture)?;
    let method = methods
        .methods()?
        .next()
        .transpose()?
        .ok_or(TestError::Fixture)?;
    let plan = NfcReaderPlan::from_qr(
        &context,
        &method,
        NativeNfcCapabilities::new(127, 128, false)?,
    )?;
    run(&ReaderTransportPlan::Nfc(&plan))
}
