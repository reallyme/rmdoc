// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    HandoverCapture, IsoEncodingProfile, ProximityHandoverMethod, SensitiveBytes, SessionData,
    SessionStatusKind, UnverifiedProximityTranscript, UnverifiedSessionEstablishment,
    encode_proximity_transcript, match_proximity_engagement,
};
use mdoc_crypto::{Aes256GcmProvider, Aes256Key, GcmNonce, HkdfInput, ReallyMeCrypto};
use mdoc_proximity::{
    ChannelClose, MAX_SESSION_MESSAGE_BYTES, ProximityTransport, ProximityTransportError,
    ReaderSession, ReaderSessionState, SessionControl, SessionInterruption, SessionTransportEvent,
};
use std::{cell::Cell, rc::Rc};
use zeroize::ZeroizeOnDrop;

struct Native<'a> {
    input: &'a [u8],
    mode: u8,
    sent: Rc<Cell<u8>>,
    closed: Rc<Cell<u8>>,
    dropped: Rc<Cell<u8>>,
    profile: IsoEncodingProfile,
}
impl ZeroizeOnDrop for Native<'_> {}
impl Drop for Native<'_> {
    fn drop(&mut self) {
        self.dropped.set(1);
    }
}
impl ProximityTransport for Native<'_> {
    fn open(&mut self, _: &mut dyn SessionControl) -> Result<(), ProximityTransportError> {
        Ok(())
    }
    fn send(
        &mut self,
        message: &[u8],
        _: &mut dyn SessionControl,
    ) -> Result<(), ProximityTransportError> {
        let next = self
            .sent
            .get()
            .checked_add(1)
            .ok_or(ProximityTransportError::InvalidMessage)?;
        self.sent.set(next);
        if next == 1 {
            let first = UnverifiedSessionEstablishment::parse::<4096>(message, self.profile)
                .map_err(|_| ProximityTransportError::InvalidMessage)?;
            if first.encrypted_request()
                != hex_literal::hex!(
                    "7a5893dccaa4360c41eed3a15bbb879178ba053046129faf99874f5d7083b975"
                )
            {
                return Err(ProximityTransportError::InvalidMessage);
            }
        } else {
            let status = SessionData::parse::<4096>(message, self.profile)
                .map_err(|_| ProximityTransportError::InvalidMessage)?;
            if status.encrypted_data().is_some() || status.status().is_none() {
                return Err(ProximityTransportError::InvalidMessage);
            }
        }
        if self.mode == 1 {
            Err(ProximityTransportError::DeliveryUnknown)
        } else {
            Ok(())
        }
    }
    fn receive(
        &mut self,
        _: &mut dyn SessionControl,
    ) -> Result<SessionTransportEvent, ProximityTransportError> {
        if self.mode == 2 {
            return Err(ProximityTransportError::Disconnected);
        }
        if self.mode == 3 {
            return Ok(SessionTransportEvent::PeerEnd);
        }
        SensitiveBytes::<MAX_SESSION_MESSAGE_BYTES>::copy_from_slice(self.input)
            .map(SessionTransportEvent::Message)
            .map_err(|_| ProximityTransportError::InvalidMessage)
    }
    fn close(&mut self, _: ChannelClose) -> Result<(), ProximityTransportError> {
        let next = self
            .closed
            .get()
            .checked_add(1)
            .ok_or(ProximityTransportError::CloseFailed)?;
        self.closed.set(next);
        if self.mode == 4 {
            Err(ProximityTransportError::CloseFailed)
        } else {
            Ok(())
        }
    }
}
struct Control {
    checks: u8,
    fail: u8,
}
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        self.checks = self
            .checks
            .checked_add(1)
            .ok_or(SessionInterruption::Deadline)?;
        if self.fail == self.checks {
            Err(SessionInterruption::Cancelled)
        } else {
            Ok(())
        }
    }
}
/// Exercise received session maps, terminal states and native/control failure cleanup.
/// # Errors
/// Returns fixed protocol, exact-output or ownership invariant failures.
pub fn exercise_reader_session(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let profile = if input.first().copied().unwrap_or(0) & 1 == 0 {
        IsoEncodingProfile::Iso2021
    } else {
        IsoEncodingProfile::Edition2Draft
    };
    let mode = input.get(1).copied().unwrap_or(0) % 5;
    let fail = input.get(2).copied().unwrap_or(0) % 9;
    let received = input.get(3..).unwrap_or(&[]);
    let raw = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        profile,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let capture = HandoverCapture::qr();
    let handover = capture
        .encode::<16>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let handover = handover
        .view(profile)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let context = match_proximity_engagement(raw.engagement(), &capture, &handover)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let transcript = encode_proximity_transcript::<4096>(&context, raw.reader_key())
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let sent = Rc::new(Cell::new(0));
    let closed = Rc::new(Cell::new(0));
    let dropped = Rc::new(Cell::new(0));
    let native = Native {
        input: received,
        mode,
        sent: sent.clone(),
        closed: closed.clone(),
        dropped: dropped.clone(),
        profile,
    };
    let mut control = Control { checks: 0, fail };
    let material = HkdfInput::from_slice(&hex_literal::hex!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    ))
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let mut session = match ReaderSession::open(
        material,
        &transcript,
        &ReallyMeCrypto,
        &ReallyMeCrypto,
        native,
        &mut control,
    ) {
        Ok(session) => session,
        Err(_) => {
            if closed.get() != 1 || dropped.get() != 1 || fail > 2 || fail == 0 {
                return Err(InvariantReason::Cleanup.into());
            }
            return Ok(());
        }
    };
    let result = session.request(&ReallyMeCrypto, b"reader-request-1", &mut control);
    let expected_success = if fail != 0 || mode == 1 || mode == 2 {
        false
    } else if mode == 3 {
        true
    } else if let Ok(wire) = SessionData::parse::<4096>(received, profile) {
        let status = wire.status().map(|s| s.kind());
        let key = Aes256Key::from_slice(&hex_literal::hex!(
            "1905474e93e35b7e80a94220dbdc4d6181c3e7fbde02ec94bd2d6698f7a73c82"
        ))
        .map_err(|_| InvariantReason::InvalidSchema)?;
        let nonce = GcmNonce::from_slice(&hex_literal::hex!("000000000000000100000001"))
            .map_err(|_| InvariantReason::InvalidSchema)?;
        status != Some(SessionStatusKind::Unrecognized)
            && !(mode == 4 && status.is_some())
            && wire
                .encrypted_data()
                .is_none_or(|data| ReallyMeCrypto.decrypt(&key, &nonce, &[], data).is_ok())
    } else {
        false
    };
    if result.is_ok() != expected_success {
        return Err(InvariantReason::RejectionReason.into());
    }
    if let Ok(reply) = &result {
        if mode == 3 {
            if !reply.peer_transport_ended()
                || !matches!(session.state(), ReaderSessionState::Closed(_))
            {
                return Err(InvariantReason::RejectionReason.into());
            }
        } else {
            let wire = SessionData::parse::<4096>(received, profile)
                .map_err(|_| InvariantReason::RejectionReason)?;
            if wire.status().map(|s| s.kind()) != reply.peer_status()
                || reply.peer_status() == Some(SessionStatusKind::Unrecognized)
            {
                return Err(InvariantReason::RejectionReason.into());
            }
            if let Some(ciphertext) = wire.encrypted_data() {
                let key = Aes256Key::from_slice(&hex_literal::hex!(
                    "1905474e93e35b7e80a94220dbdc4d6181c3e7fbde02ec94bd2d6698f7a73c82"
                ))
                .map_err(|_| InvariantReason::InvalidSchema)?;
                let nonce = GcmNonce::from_slice(&hex_literal::hex!("000000000000000100000001"))
                    .map_err(|_| InvariantReason::InvalidSchema)?;
                let expected = ReallyMeCrypto
                    .decrypt(&key, &nonce, &[], ciphertext)
                    .map_err(|_| InvariantReason::RejectionReason)?;
                if reply.plaintext().map(|p| p.as_slice()) != Some(expected.as_slice()) {
                    return Err(InvariantReason::BytePreservation.into());
                }
            } else if reply.plaintext().is_some() {
                return Err(InvariantReason::BytePreservation.into());
            }
        }
    } else if !matches!(session.state(), ReaderSessionState::Closed(_)) {
        return Err(InvariantReason::Cleanup.into());
    }
    drop(result);
    drop(session);
    if closed.get() != 1 || dropped.get() != 1 || sent.get() > 2 {
        return Err(InvariantReason::Cleanup.into());
    }
    Ok(())
}
