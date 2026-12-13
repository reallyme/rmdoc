// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use codec_cbor::general::{Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    EncodedProximityTranscript, ErrorReason, HandoverCapture, IsoEncodingProfile, ProtocolVersion,
    ProximityHandoverMethod, SensitiveBytes, SessionData, UnverifiedDeviceResponse,
    UnverifiedProximityTranscript, WireErrorReason, encode_proximity_transcript,
    match_proximity_engagement,
};
use mdoc_crypto::{Aes256GcmProvider, Aes256Key, GcmNonce, HkdfInput, ReallyMeCrypto};
use mdoc_proximity::{
    ChannelClose, MAX_SESSION_MESSAGE_BYTES, ProximityTransport, ProximityTransportError,
    ReaderSession, ReaderSessionState, SessionControl, SessionInterruption, SessionTransportEvent,
};
use std::{cell::Cell, rc::Rc};
use zeroize::ZeroizeOnDrop;

const ALTER_TAG: u8 = 1;
const CLOSE_FAILS: u8 = 2;
const CLOSE_CANCELS: u8 = 4;
const RECEIVE_FAILS: u8 = 8;
#[derive(Default)]
struct Counts {
    sent: Cell<u8>,
    closed: Cell<u8>,
    dropped: Cell<u8>,
    cancelled: Cell<bool>,
    report: Cell<Option<u64>>,
    overflow: Cell<bool>,
}
struct Channel {
    message: Option<SensitiveBytes<MAX_SESSION_MESSAGE_BYTES>>,
    counts: Rc<Counts>,
    mode: u8,
    faults: u8,
    profile: IsoEncodingProfile,
}
impl ZeroizeOnDrop for Channel {}
impl Drop for Channel {
    fn drop(&mut self) {
        if let Some(next) = self.counts.dropped.get().checked_add(1) {
            self.counts.dropped.set(next);
        } else {
            self.counts.overflow.set(true);
        }
    }
}
impl ProximityTransport for Channel {
    fn open(&mut self, _: &mut dyn SessionControl) -> Result<(), ProximityTransportError> {
        Ok(())
    }
    fn send(
        &mut self,
        message: &[u8],
        _: &mut dyn SessionControl,
    ) -> Result<(), ProximityTransportError> {
        let count = self
            .counts
            .sent
            .get()
            .checked_add(1)
            .ok_or(ProximityTransportError::InvalidMessage)?;
        self.counts.sent.set(count);
        if count > 1 {
            let model = SessionData::parse::<4096>(message, self.profile)
                .map_err(|_| ProximityTransportError::InvalidMessage)?;
            self.counts.report.set(model.status().map(|s| s.code()));
        }
        Ok(())
    }
    fn receive(
        &mut self,
        _: &mut dyn SessionControl,
    ) -> Result<SessionTransportEvent, ProximityTransportError> {
        if self.faults & RECEIVE_FAILS != 0 {
            return Err(ProximityTransportError::Disconnected);
        }
        if self.mode == 3 {
            return Ok(SessionTransportEvent::PeerEnd);
        }
        self.message
            .take()
            .map(SessionTransportEvent::Message)
            .ok_or(ProximityTransportError::Disconnected)
    }
    fn close(&mut self, _: ChannelClose) -> Result<(), ProximityTransportError> {
        self.counts.closed.set(
            self.counts
                .closed
                .get()
                .checked_add(1)
                .ok_or(ProximityTransportError::CloseFailed)?,
        );
        if self.faults & CLOSE_CANCELS != 0 {
            self.counts.cancelled.set(true);
        }
        if self.faults & CLOSE_FAILS != 0 {
            Err(ProximityTransportError::CloseFailed)
        } else {
            Ok(())
        }
    }
}
struct Control {
    checks: u8,
    fail: u8,
    counts: Rc<Counts>,
}
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        self.checks = self
            .checks
            .checked_add(1)
            .ok_or(SessionInterruption::Deadline)?;
        if self.counts.cancelled.get() {
            return Err(SessionInterruption::Cancelled);
        }
        if self.fail == self.checks {
            Err(SessionInterruption::Deadline)
        } else {
            Ok(())
        }
    }
}
fn message(
    body: &[u8],
    mode: u8,
    faults: u8,
) -> Result<SensitiveBytes<MAX_SESSION_MESSAGE_BYTES>, InvariantError> {
    let cipher = if mode <= 1 {
        let key = Aes256Key::from_slice(&hex_literal::hex!(
            "1905474e93e35b7e80a94220dbdc4d6181c3e7fbde02ec94bd2d6698f7a73c82"
        ))
        .map_err(|_| InvariantReason::InvalidSchema)?;
        let nonce = GcmNonce::from_slice(&hex_literal::hex!("000000000000000100000001"))
            .map_err(|_| InvariantReason::InvalidSchema)?;
        let mut bytes = ReallyMeCrypto
            .encrypt(&key, &nonce, &[], body)
            .map_err(|_| InvariantReason::ProviderFailure)?
            .into_zeroizing();
        if faults & ALTER_TAG != 0 {
            *bytes.last_mut().ok_or(InvariantReason::InvalidSchema)? ^= 1;
        }
        Some(bytes)
    } else {
        None
    };
    let mut fields = Vec::new();
    if let Some(cipher) = &cipher {
        fields.push(MapEntry::new(
            ValueRef::Text("data"),
            ValueRef::Bytes(cipher),
        ));
    }
    if mode != 0 {
        fields.push(MapEntry::new(
            ValueRef::Text("status"),
            ValueRef::Unsigned(if mode == 4 { 10 } else { 20 }),
        ));
    }
    let encoded = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    SensitiveBytes::copy_from_slice(encoded.as_bytes())
        .map_err(|_| InvariantReason::InvalidSchema.into())
}
fn expected(
    body: &[u8],
    profile: IsoEncodingProfile,
) -> Result<UnverifiedDeviceResponse<'_>, mdoc_core::ReaderError> {
    let response = UnverifiedDeviceResponse::parse::<4096>(body, profile)?;
    response
        .version()
        .ensure_major_not_newer_than(ProtocolVersion::parse("1.0")?)?;
    response.version().ensure_supported_major()?;
    Ok(response)
}
fn exercise(
    body: &[u8],
    mode: u8,
    faults: u8,
    fail: u8,
    transcript: &EncodedProximityTranscript<'_>,
) -> Result<(), InvariantError> {
    let profile = transcript.context().engagement().encoding_profile();
    let counts = Rc::new(Counts::default());
    let native = Channel {
        message: Some(message(body, mode, faults)?),
        counts: counts.clone(),
        mode,
        faults,
        profile,
    };
    let mut control = Control {
        checks: 0,
        fail,
        counts: counts.clone(),
    };
    let input = HkdfInput::from_slice(&hex_literal::hex!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    ))
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let mut session = match ReaderSession::open(
        input,
        transcript,
        &ReallyMeCrypto,
        &ReallyMeCrypto,
        native,
        &mut control,
    ) {
        Ok(session) => session,
        Err(_) => {
            if !(1..=2).contains(&fail) || counts.closed.get() != 1 || counts.dropped.get() != 1 {
                return Err(InvariantReason::Cleanup.into());
            }
            return Ok(());
        }
    };
    let model = expected(body, profile);
    let terminal = mode != 0;
    let success = (fail == 0 || (fail == 9 && !terminal))
        && faults & RECEIVE_FAILS == 0
        && (!terminal || faults & (CLOSE_FAILS | CLOSE_CANCELS) == 0)
        && (mode > 1 || (faults & ALTER_TAG == 0 && model.is_ok()));
    let result = session.request_response(&ReallyMeCrypto, b"reader-request-1", &mut control);
    if result.is_ok() != success {
        return Err(InvariantReason::RejectionReason.into());
    }
    if let Ok(reply) = &result {
        if !core::ptr::eq(reply.transcript(), transcript) {
            return Err(InvariantReason::BytePreservation.into());
        }
        let view = reply
            .device_response()
            .map_err(|_| InvariantReason::RejectionReason)?;
        if mode <= 1 {
            let view = view.ok_or(InvariantReason::BytePreservation)?;
            let expected = model
                .as_ref()
                .map_err(|_| InvariantReason::RejectionReason)?;
            if view.as_encoded() != body
                || view.document_count() != expected.document_count()
                || view.status() != expected.status()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
        } else if view.is_some() || reply.session_reply().plaintext().is_some() {
            return Err(InvariantReason::BytePreservation.into());
        }
    } else if !matches!(session.state(), ReaderSessionState::Closed(_)) {
        return Err(InvariantReason::Cleanup.into());
    }
    if fail == 0 && faults == 0 && mode <= 1 {
        let report = match model {
            Err(error)
                if matches!(
                    error.reason(),
                    ErrorReason::Wire(
                        WireErrorReason::MalformedCbor
                            | WireErrorReason::EncodingRule
                            | WireErrorReason::DuplicateKey
                            | WireErrorReason::InvalidText
                    )
                ) =>
            {
                Some(11)
            }
            _ => None,
        };
        if counts.report.get() != report {
            return Err(InvariantReason::RejectionReason.into());
        }
    }
    drop(result);
    drop(session);
    if counts.overflow.get()
        || counts.closed.get() != 1
        || counts.dropped.get() != 1
        || counts.sent.get() > 2
    {
        return Err(InvariantReason::Cleanup.into());
    }
    Ok(())
}
/// Exercise authenticated document-body interpretation and final native/control delivery gates.
/// # Errors
/// Returns fixed model, exact-owner, protocol-report, late-control and cleanup failures.
pub fn exercise_mdoc_exchange(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES || input.len() < 4 {
        return Ok(());
    }
    let profile = if input.first().copied().unwrap_or(0) & 1 == 0 {
        IsoEncodingProfile::Iso2021
    } else {
        IsoEncodingProfile::Edition2Draft
    };
    let mode = input.get(1).copied().unwrap_or(0) % 5;
    let faults = input.get(2).copied().unwrap_or(0) & 15;
    let fail = input.get(3).copied().unwrap_or(0) % 10;
    let raw = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        profile,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let capture = HandoverCapture::qr();
    let handover = capture
        .encode::<1024>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let handover = handover
        .view(profile)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let context = match_proximity_engagement(raw.engagement(), &capture, &handover)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let transcript = encode_proximity_transcript::<4096>(&context, raw.reader_key())
        .map_err(|_| InvariantReason::InvalidSchema)?;
    exercise(
        input.get(4..).ok_or(InvariantReason::InvalidSchema)?,
        mode,
        faults,
        fail,
        &transcript,
    )
}
