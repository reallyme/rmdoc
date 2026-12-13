// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    EncodedProximityTranscript, EngagementCipherSuiteHint, HandoverCapture, IsoEncodingProfile,
    ProximityEngagementContext, ProximityHandoverMethod, RetrievalOptions, SensitiveBytes,
    UnverifiedDeviceEngagement, UnverifiedProximityTranscript, encode_proximity_transcript,
    match_proximity_engagement,
};
use mdoc_crypto::{HkdfInput, ReallyMeCrypto};
use mdoc_proximity::{
    BleGattReaderPlan, ChannelClose, MAX_SESSION_MESSAGE_BYTES, NativeBleCapabilities,
    NativeBleCarrier, NativeBleUuidSource, NativeNfcCapabilities, NativeTransportFactory,
    NfcCarrierConfiguration, NfcReaderPlan, ProximityTransport, ProximityTransportError,
    ReaderBleRole, ReaderSession, ReaderTransportPlan, SessionControl, SessionInterruption,
    SessionTransportEvent,
};
use std::{cell::Cell, rc::Rc};
use zeroize::ZeroizeOnDrop;

#[derive(Default)]
struct Counts {
    prepared: Cell<u8>,
    opened: Cell<u8>,
    sent: Cell<u8>,
    closed: Cell<u8>,
    dropped: Cell<u8>,
    overflow: Cell<bool>,
}
fn increment(count: &Cell<u8>) -> Result<(), ProximityTransportError> {
    count.set(
        count
            .get()
            .checked_add(1)
            .ok_or(ProximityTransportError::InvalidMessage)?,
    );
    Ok(())
}
struct Channel {
    counts: Rc<Counts>,
    fail_open: bool,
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
        increment(&self.counts.opened)?;
        if self.fail_open {
            Err(ProximityTransportError::Unavailable)
        } else {
            Ok(())
        }
    }
    fn send(
        &mut self,
        _: &[u8],
        _: &mut dyn SessionControl,
    ) -> Result<(), ProximityTransportError> {
        increment(&self.counts.sent)
    }
    fn receive(
        &mut self,
        _: &mut dyn SessionControl,
    ) -> Result<SessionTransportEvent, ProximityTransportError> {
        SensitiveBytes::<MAX_SESSION_MESSAGE_BYTES>::copy_from_slice(b"\xa1\x66status\x14")
            .map(SessionTransportEvent::Message)
            .map_err(|_| ProximityTransportError::InvalidMessage)
    }
    fn close(&mut self, _: ChannelClose) -> Result<(), ProximityTransportError> {
        increment(&self.counts.closed)
    }
}
struct Factory<'a> {
    context: &'a ProximityEngagementContext<'a>,
    counts: Rc<Counts>,
    mode: u8,
}
impl ZeroizeOnDrop for Factory<'_> {}
impl NativeTransportFactory for Factory<'_> {
    type Transport = Channel;
    fn prepare(
        &mut self,
        selected: &ReaderTransportPlan<'_>,
        _: &mut dyn SessionControl,
    ) -> Result<Channel, ProximityTransportError> {
        increment(&self.counts.prepared)?;
        if !core::ptr::eq(selected.context(), self.context) {
            return Err(ProximityTransportError::InvalidMessage);
        }
        if let ReaderTransportPlan::Nfc(plan) = selected
            && (plan.exchange().command_data_bytes() != 255
                || plan.exchange().response_data_bytes() != 256)
        {
            return Err(ProximityTransportError::InvalidMessage);
        }
        if self.mode == 2 {
            return Err(ProximityTransportError::Unavailable);
        }
        Ok(Channel {
            counts: self.counts.clone(),
            fail_open: self.mode == 3,
        })
    }
}
struct Control {
    checks: u8,
    mode: u8,
}
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        self.checks = self
            .checks
            .checked_add(1)
            .ok_or(SessionInterruption::Deadline)?;
        if (self.mode == 1 && self.checks == 1) || (self.mode == 4 && self.checks == 2) {
            Err(SessionInterruption::Cancelled)
        } else {
            Ok(())
        }
    }
}
fn run(
    selected: &ReaderTransportPlan<'_>,
    transcript: &EncodedProximityTranscript<'_>,
    mode: u8,
) -> Result<(), InvariantError> {
    let counts = Rc::new(Counts::default());
    let mut factory = Factory {
        context: selected.context(),
        counts: counts.clone(),
        mode,
    };
    let mut control = Control { checks: 0, mode };
    let material = HkdfInput::from_slice(&hex_literal::hex!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    ))
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let suite = transcript
        .context()
        .engagement()
        .security()
        .cipher_suite_hint()
        == EngagementCipherSuiteHint::Suite1;
    let result = ReaderSession::open_on(
        material,
        transcript,
        &ReallyMeCrypto,
        &ReallyMeCrypto,
        selected,
        &mut factory,
        &mut control,
    );
    let success = mode == 0 && suite;
    if result.is_ok() != success {
        return Err(InvariantReason::RejectionReason.into());
    }
    if let Ok(mut session) = result {
        session
            .request(&ReallyMeCrypto, b"synthetic-request", &mut control)
            .map_err(|_| InvariantReason::ProviderFailure)?;
    }
    let prepared = suite && mode != 1 && mode != 5;
    let created = prepared && mode != 2;
    let opened = created && mode != 4;
    if counts.overflow.get()
        || counts.prepared.get() != u8::from(prepared)
        || counts.opened.get() != u8::from(opened)
        || counts.closed.get() != u8::from(created)
        || counts.dropped.get() != u8::from(created)
        || counts.sent.get() != u8::from(success)
    {
        return Err(InvariantReason::Cleanup.into());
    }
    Ok(())
}
/// Exercise actual native-plan/transcript association, provider gates and linear factory cleanup.
/// # Errors
/// Returns fixed source/association/activation/control/cleanup invariant failures.
pub fn exercise_transport_selection(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES || input.len() < 4 {
        return Ok(());
    }
    let profile = if input.first().copied().unwrap_or(0) & 1 == 0 {
        IsoEncodingProfile::Iso2021
    } else {
        IsoEncodingProfile::Edition2Draft
    };
    let acquisition = match input.get(1).copied().unwrap_or(0) % 3 {
        0 => ProximityHandoverMethod::Qr,
        1 => ProximityHandoverMethod::NfcStatic,
        _ => ProximityHandoverMethod::NfcNegotiated,
    };
    let choice = input.get(2).copied().unwrap_or(0) % 3;
    let mode = input.get(3).copied().unwrap_or(0) % 6;
    let Ok(root) = UnverifiedDeviceEngagement::parse::<4096>(
        input.get(4..).ok_or(InvariantReason::InvalidSchema)?,
        profile,
    ) else {
        return Ok(());
    };
    let capture = match acquisition {
        ProximityHandoverMethod::Qr => HandoverCapture::qr(),
        ProximityHandoverMethod::NfcStatic => HandoverCapture::nfc_static(b"synthetic-select")
            .map_err(|_| InvariantReason::InvalidSchema)?,
        ProximityHandoverMethod::NfcNegotiated => {
            HandoverCapture::nfc_negotiated(b"synthetic-select", b"synthetic-request")
                .map_err(|_| InvariantReason::InvalidSchema)?
        }
    };
    let handover = capture
        .encode::<1024>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let handover = handover
        .view(profile)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let Ok(context) = match_proximity_engagement(&root, &capture, &handover) else {
        return Ok(());
    };
    let other = match_proximity_engagement(&root, &capture, &handover)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let selected_context = if mode == 5 { &other } else { &context };
    let original = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        profile,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let transcript = encode_proximity_transcript::<524288>(&context, original.reader_key())
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let native_nfc =
        NativeNfcCapabilities::new(255, 256, false).map_err(|_| InvariantReason::InvalidSchema)?;
    let role = if choice == 1 {
        ReaderBleRole::CentralClient
    } else {
        ReaderBleRole::PeripheralServer
    };
    if acquisition == ProximityHandoverMethod::Qr {
        let methods = root
            .retrieval_methods()
            .ok_or(InvariantReason::InvalidSchema)?;
        for item in methods
            .methods()
            .map_err(|_| InvariantReason::InvalidSchema)?
        {
            let item = item.map_err(|_| InvariantReason::InvalidSchema)?;
            match item.options() {
                RetrievalOptions::Nfc(_) if choice == 0 => {
                    let plan = NfcReaderPlan::from_qr(selected_context, &item, native_nfc)
                        .map_err(|_| InvariantReason::RejectionReason)?;
                    run(&ReaderTransportPlan::Nfc(&plan), &transcript, mode)?;
                }
                RetrievalOptions::Ble(_) if choice != 0 => {
                    if let Ok(plan) = BleGattReaderPlan::from_qr(
                        selected_context,
                        &item,
                        role,
                        NativeBleCapabilities::new(true, true),
                    ) {
                        run(&ReaderTransportPlan::BleGatt(&plan), &transcript, mode)?;
                    }
                }
                _ => {}
            }
        }
    } else if choice == 0 {
        let carrier = NfcCarrierConfiguration::from_native_record(
            b"iso.org:18013:nfc",
            b"nfc",
            b"nfc",
            &[1, 2, 1, 255, 3, 2, 1, 0],
        )
        .map_err(|_| InvariantReason::InvalidSchema)?;
        let plan = NfcReaderPlan::from_native_handover(selected_context, &carrier, native_nfc)
            .map_err(|_| InvariantReason::RejectionReason)?;
        run(&ReaderTransportPlan::Nfc(&plan), &transcript, mode)?;
    } else {
        let uuid = hex_literal::hex!("12345678123456789234567812345678");
        let source = if acquisition == ProximityHandoverMethod::NfcNegotiated
            && role == ReaderBleRole::PeripheralServer
        {
            NativeBleUuidSource::Request
        } else {
            NativeBleUuidSource::Select
        };
        let carrier = NativeBleCarrier::new(true, true, &uuid, source)
            .map_err(|_| InvariantReason::InvalidSchema)?;
        let plan = BleGattReaderPlan::from_native_handover(
            selected_context,
            &carrier,
            role,
            NativeBleCapabilities::new(true, true),
        )
        .map_err(|_| InvariantReason::RejectionReason)?;
        run(&ReaderTransportPlan::BleGatt(&plan), &transcript, mode)?;
    }
    Ok(())
}
