// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::bind_native_control::with_control;
use crate::define_native_transport::{
    NativeCloseV1, NativeDestroyV1, NativeOpenV1, NativePrepareBleV1, NativePrepareNfcV1,
    NativeReceiveV1, NativeSendV1,
};
use crate::{
    NativeBlePlanV1, NativeNfcPlanV1, NativeTransportCallbacksV1, NativeTransportSetupErrorReason,
    NativeTransportStatus,
};
use core::ffi::c_void;
use core::ptr::NonNull;
use mdoc_core::SensitiveBytes;
use mdoc_crypto::ReallyMeCrypto;
use mdoc_proximity::{
    BleGattReaderPlan, ChannelClose, MAX_SESSION_MESSAGE_BYTES, NativeTransportFactory,
    ProximityTransport, ProximityTransportError as Error, ReaderBleRole, ReaderTransportPlan,
    SessionControl, SessionTransportEvent,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// One worker-thread factory adopting a native channel context.
/// The context and all callback resources are destroyed if unused or when the
/// selected session ends. Moving the factory to another thread is unsupported.
/// ```compile_fail
/// use reallyme_mdoc_reader_ffi::NativeCallbackFactoryV1;
/// fn require_send<T: Send>() {}
/// require_send::<NativeCallbackFactoryV1>();
/// ```
pub struct NativeCallbackFactoryV1 {
    channel: Option<NativeCallbackChannelV1>,
}

// The factory owns only the channel below and no Rust-side data buffer.
// The marker satisfies the transport factory's cleanup bound.
impl ZeroizeOnDrop for NativeCallbackFactoryV1 {}

impl NativeCallbackFactoryV1 {
    /// Adopt the table and its explicit destroy responsibility on success.
    /// # Errors
    /// Returns a fixed missing-context or missing-callback reason. On either
    /// error the foreign caller retains ownership and must destroy the context.
    /// # Safety
    /// `context` must refer to live uniquely owned native state compatible with
    /// the table through `destroy`. Each function must follow the header's
    /// bounds, buffer lifetime, cancellation and non-unwinding contract. The
    /// caller gives up use of the context after successful adoption. A callback
    /// may not keep Rust pointers or use them from another thread.
    pub unsafe fn adopt(
        table: NativeTransportCallbacksV1,
    ) -> Result<Self, NativeTransportSetupErrorReason> {
        use NativeTransportSetupErrorReason::{MissingCallback, MissingContext};
        let context = NonNull::new(table.context).ok_or(MissingContext)?;
        if table.prepare_ble.is_none() && table.prepare_nfc.is_none() {
            return Err(MissingCallback);
        }
        Ok(Self {
            channel: Some(NativeCallbackChannelV1 {
                context,
                prepare_ble: table.prepare_ble,
                prepare_nfc: table.prepare_nfc,
                open: table.open.ok_or(MissingCallback)?,
                send: table.send.ok_or(MissingCallback)?,
                receive: table.receive.ok_or(MissingCallback)?,
                close: table.close.ok_or(MissingCallback)?,
                destroy: table.destroy.ok_or(MissingCallback)?,
                state: State::Unprepared,
            }),
        })
    }
}

impl NativeTransportFactory for NativeCallbackFactoryV1 {
    type Transport = NativeCallbackChannelV1;

    fn prepare(
        &mut self,
        plan: &ReaderTransportPlan<'_>,
        control: &mut dyn SessionControl,
    ) -> Result<Self::Transport, Error> {
        let mut channel = self.channel.take().ok_or(Error::Unavailable)?;
        channel.prepare(plan, control)?;
        Ok(channel)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Unprepared,
    Prepared,
    Open,
    Ended,
    Failed,
    Closed,
}

/// Adopted native channel. Only its factory can construct a prepared instance.
pub struct NativeCallbackChannelV1 {
    context: NonNull<c_void>,
    prepare_ble: Option<NativePrepareBleV1>,
    prepare_nfc: Option<NativePrepareNfcV1>,
    open: NativeOpenV1,
    send: NativeSendV1,
    receive: NativeReceiveV1,
    close: NativeCloseV1,
    destroy: NativeDestroyV1,
    state: State,
}

// The channel holds a native context pointer, callback pointers and a public
// lifecycle state, with no Rust-owned message bytes. Frames are cleared by the
// session that owns them; native buffers remain under the platform adapter's
// destroy contract, which this type's destructor invokes exactly once.
impl ZeroizeOnDrop for NativeCallbackChannelV1 {}

impl NativeCallbackChannelV1 {
    fn prepare(
        &mut self,
        plan: &ReaderTransportPlan<'_>,
        control: &mut dyn SessionControl,
    ) -> Result<(), Error> {
        let result = match plan {
            ReaderTransportPlan::BleGatt(plan) => {
                let prepare = self.prepare_ble.ok_or(Error::Unavailable)?;
                let parameters = project_ble(plan)?;
                self.state = State::Failed;
                // SAFETY: adopt validated the ownership contract. Both borrowed
                // arguments stay on this worker and outlive this synchronous call.
                with_control(control, |control| unsafe {
                    prepare(self.context.as_ptr(), &parameters, control)
                })
            }
            ReaderTransportPlan::Nfc(plan) => {
                let prepare = self.prepare_nfc.ok_or(Error::Unavailable)?;
                let exchange = plan.exchange();
                let parameters = NativeNfcPlanV1 {
                    command_data_bytes: exchange.command_data_bytes(),
                    response_data_bytes: exchange.response_data_bytes(),
                    extended_length: u32::from(exchange.extended_length_supported()),
                };
                self.state = State::Failed;
                // SAFETY: adopt bound this context and its operation table.
                // Neither the control nor the selected plan outlives the call.
                with_control(control, |control| unsafe {
                    prepare(self.context.as_ptr(), &parameters, control)
                })
            }
        };
        NativeTransportStatus::result(result)?;
        self.state = State::Prepared;
        Ok(())
    }
}

impl ProximityTransport for NativeCallbackChannelV1 {
    fn open(&mut self, control: &mut dyn SessionControl) -> Result<(), Error> {
        if self.state != State::Prepared {
            return Err(Error::Unavailable);
        }
        self.state = State::Failed;
        // SAFETY: This uniquely owned context was prepared successfully. The
        // controller applies only to this synchronous open on the same worker.
        let result = with_control(control, |control| unsafe {
            (self.open)(self.context.as_ptr(), control)
        });
        NativeTransportStatus::result(result)?;
        self.state = State::Open;
        Ok(())
    }

    fn send(&mut self, message: &[u8], control: &mut dyn SessionControl) -> Result<(), Error> {
        if self.state != State::Open {
            return Err(Error::Disconnected);
        }
        self.state = State::Failed;
        if message.is_empty() || message.len() > MAX_SESSION_MESSAGE_BYTES {
            return Err(Error::InvalidMessage);
        }
        // SAFETY: message is an initialized immutable borrow for this call.
        // The native implementation cannot retain the bytes or the controller.
        let result = with_control(control, |control| unsafe {
            (self.send)(
                self.context.as_ptr(),
                message.as_ptr(),
                message.len(),
                control,
            )
        });
        NativeTransportStatus::result(result)?;
        self.state = State::Open;
        Ok(())
    }

    fn receive(
        &mut self,
        control: &mut dyn SessionControl,
    ) -> Result<SessionTransportEvent, Error> {
        if self.state != State::Open {
            return Err(Error::Disconnected);
        }
        self.state = State::Failed;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(MAX_SESSION_MESSAGE_BYTES)
            .map_err(|_| Error::Unavailable)?;
        bytes.resize(MAX_SESSION_MESSAGE_BYTES, 0u8);
        let mut written = 0;
        // SAFETY: The callback borrows this initialized exclusive destination
        // and length output on this worker. Capacity is the actual allocation
        // extent made writable by Rust, and the count is validated on return.
        let result = with_control(control, |control| unsafe {
            (self.receive)(
                self.context.as_ptr(),
                bytes.as_mut_ptr(),
                bytes.len(),
                &mut written,
                control,
            )
        });
        if result == NativeTransportStatus::PeerEnd.code() {
            return if written == 0 {
                self.state = State::Ended;
                Ok(SessionTransportEvent::PeerEnd)
            } else {
                Err(Error::InvalidMessage)
            };
        }
        NativeTransportStatus::result(result)?;
        if written == 0 || written > bytes.len() {
            return Err(Error::InvalidMessage);
        }
        // Clear any bytes the callback wrote beyond the returned message. The
        // same protected owner crosses into the session without a second copy.
        if let Some(tail) = bytes.get_mut(written..) {
            use zeroize::Zeroize;
            tail.zeroize();
        }
        bytes.truncate(written);
        let message = SensitiveBytes::from_zeroizing(bytes).map_err(|_| Error::InvalidMessage)?;
        self.state = State::Open;
        Ok(SessionTransportEvent::Message(message))
    }

    fn close(&mut self, disposition: ChannelClose) -> Result<(), Error> {
        let previous = core::mem::replace(&mut self.state, State::Closed);
        if matches!(previous, State::Unprepared | State::Closed) {
            return Ok(());
        }
        let graceful =
            matches!(previous, State::Open | State::Ended) && disposition == ChannelClose::Graceful;
        let disposition = if graceful {
            crate::NativeCloseDisposition::Graceful
        } else {
            crate::NativeCloseDisposition::Abort
        };
        // SAFETY: The context is still live and this is the only close attempt.
        // Only a successfully open channel can qualify for graceful closure.
        let result = unsafe { (self.close)(self.context.as_ptr(), disposition.code()) };
        if result == NativeTransportStatus::Ok.code() {
            Ok(())
        } else {
            Err(Error::CloseFailed)
        }
    }
}

impl Drop for NativeCallbackChannelV1 {
    fn drop(&mut self) {
        let _ = self.close(ChannelClose::Abort);
        // SAFETY: This owner is created exactly once on successful adoption.
        // No callback or Rust borrow can outlive destruction of its context.
        unsafe { (self.destroy)(self.context.as_ptr()) };
    }
}

fn project_ble(plan: &BleGattReaderPlan<'_>) -> Result<NativeBlePlanV1, Error> {
    let mut projected = NativeBlePlanV1 {
        role: match plan.role() {
            ReaderBleRole::CentralClient => crate::NativeBleRole::CentralClient.code(),
            ReaderBleRole::PeripheralServer => crate::NativeBleRole::PeripheralServer.code(),
        },
        service: *plan.service_uuid(),
        state: plan.state_characteristic(),
        outgoing: plan.outgoing_characteristic(),
        incoming: plan.incoming_characteristic(),
        ident_characteristic: [0; 16],
        ident: [0; 16],
    };
    if let Some(characteristic) = plan.ident_characteristic() {
        let ident = plan
            .derive_ident(&ReallyMeCrypto)
            .map_err(|_| Error::Unavailable)?;
        let bytes: &[u8; 16] = ident
            .as_bytes()
            .try_into()
            .map_err(|_| Error::InvalidMessage)?;
        projected.ident_characteristic = characteristic;
        projected.ident.copy_from_slice(bytes);
    }
    Ok(projected)
}
