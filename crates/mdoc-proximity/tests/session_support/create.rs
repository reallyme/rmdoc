// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "shared synthetic native fault injection supports multiple test binaries"
)]
use mdoc_core::SensitiveBytes;
use mdoc_proximity::{
    ChannelClose, MAX_SESSION_MESSAGE_BYTES, ProximityTransport, ProximityTransportError,
    SessionControl, SessionInterruption, SessionTransportEvent,
};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};
use zeroize::ZeroizeOnDrop;

#[derive(Default)]
pub struct Observed {
    pub sent: Vec<Vec<u8>>,
    pub closed: Vec<ChannelClose>,
    pub opened: usize,
    pub received: usize,
    pub dropped: usize,
}
pub struct Native {
    pub observed: Rc<RefCell<Observed>>,
    pub responses: VecDeque<Vec<u8>>,
    pub open_error: Option<ProximityTransportError>,
    pub send_error: Option<ProximityTransportError>,
    pub receive_error: Option<ProximityTransportError>,
    pub close_error: Option<ProximityTransportError>,
    pub end: bool,
    pub panic_send: bool,
    pub panic_close: bool,
    pub send_error_at: Option<usize>,
}
impl Native {
    pub fn new(responses: impl IntoIterator<Item = Vec<u8>>) -> (Self, Rc<RefCell<Observed>>) {
        let observed = Rc::new(RefCell::new(Observed::default()));
        (
            Self {
                observed: observed.clone(),
                responses: responses.into_iter().collect(),
                open_error: None,
                send_error: None,
                receive_error: None,
                close_error: None,
                end: false,
                panic_send: false,
                panic_close: false,
                send_error_at: None,
            },
            observed,
        )
    }
}
// Fixtures contain synthetic ciphertext/control data only. Native production
// adapters must additionally clear retained PII and cancel/release platform handles.
impl ZeroizeOnDrop for Native {}
impl Drop for Native {
    fn drop(&mut self) {
        self.observed.borrow_mut().dropped += 1;
    }
}
impl ProximityTransport for Native {
    fn open(&mut self, _: &mut dyn SessionControl) -> Result<(), ProximityTransportError> {
        self.observed.borrow_mut().opened += 1;
        self.open_error.map_or(Ok(()), Err)
    }
    fn send(
        &mut self,
        bytes: &[u8],
        _: &mut dyn SessionControl,
    ) -> Result<(), ProximityTransportError> {
        self.observed.borrow_mut().sent.push(bytes.to_vec());
        if self.panic_send {
            interrupt();
        }
        if self.send_error_at == Some(self.observed.borrow().sent.len()) {
            return Err(ProximityTransportError::DeliveryUnknown);
        }
        self.send_error.map_or(Ok(()), Err)
    }
    fn receive(
        &mut self,
        _: &mut dyn SessionControl,
    ) -> Result<SessionTransportEvent, ProximityTransportError> {
        self.observed.borrow_mut().received += 1;
        if let Some(error) = self.receive_error {
            return Err(error);
        }
        if self.end {
            return Ok(SessionTransportEvent::PeerEnd);
        }
        let bytes = self
            .responses
            .pop_front()
            .ok_or(ProximityTransportError::Disconnected)?;
        SensitiveBytes::<MAX_SESSION_MESSAGE_BYTES>::copy_from_slice(&bytes)
            .map(SessionTransportEvent::Message)
            .map_err(|_| ProximityTransportError::InvalidMessage)
    }
    fn close(&mut self, disposition: ChannelClose) -> Result<(), ProximityTransportError> {
        self.observed.borrow_mut().closed.push(disposition);
        if self.panic_close {
            interrupt();
        }
        self.close_error.map_or(Ok(()), Err)
    }
}
#[derive(Default)]
pub struct Control {
    pub checks: usize,
    pub fail_at: Option<usize>,
    pub reason: Option<SessionInterruption>,
}
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        self.checks += 1;
        if self.fail_at == Some(self.checks) {
            Err(self.reason.unwrap_or(SessionInterruption::Cancelled))
        } else {
            Ok(())
        }
    }
}
pub fn status(code: u8) -> Vec<u8> {
    let mut output = b"\xa1\x66status".to_vec();
    if code < 24 {
        output.push(code);
    } else {
        output.extend_from_slice(&[0x18, code]);
    }
    output
}
pub fn data(ciphertext: &[u8], code: Option<u8>) -> Vec<u8> {
    let mut output = vec![
        if code.is_some() { 0xa2 } else { 0xa1 },
        0x64,
        b'd',
        b'a',
        b't',
        b'a',
    ];
    if let Ok(length) = u8::try_from(ciphertext.len()) {
        if length < 24 {
            output.push(0x40 | length);
        } else {
            output.extend_from_slice(&[0x58, length]);
        }
    }
    output.extend_from_slice(ciphertext);
    if let Some(code) = code {
        output.extend_from_slice(&status(code)[1..]);
    }
    output
}

#[allow(
    clippy::panic,
    reason = "test-only injected native interruption verifies terminal cleanup during unwinding"
)]
fn interrupt() {
    panic!("synthetic native interruption");
}
