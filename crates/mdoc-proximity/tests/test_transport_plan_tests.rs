// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual transport/source binding and native configuration before channel activation.
mod ble_support;
mod plan_support;
mod session_support;
mod support;
use ble_support::with_context;
use mdoc_core::{IsoEncodingProfile, ProximityHandoverMethod, encode_proximity_transcript};
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, HkdfInput, HkdfSha256Provider, ReallyMeCrypto, SecretBytes,
};
use mdoc_proximity::{
    BleGattReaderPlan, ChannelClose, NativeBleCapabilities, NativeNfcCapabilities,
    NfcCarrierConfiguration, NfcReaderPlan, ReaderBleRole, ReaderSession, ReaderTransportPlan,
    SessionErrorReason, TransportPlanErrorReason,
};
use plan_support::{Expected, Factory};
use session_support::{Control, Native, data, status};
use support::{TestError, input, with_transcript};

#[test]
fn qr_nfc_selection_supplies_actual_source_and_limits_before_working_exchange()
-> Result<(), TestError> {
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        with_transcript(profile, |transcript| {
            let context = transcript.context();
            let methods = context
                .engagement()
                .retrieval_methods()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
            let method = methods
                .methods()?
                .next()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)??;
            let nfc = NfcReaderPlan::from_qr(
                context,
                &method,
                NativeNfcCapabilities::new(512, 1024, true)?,
            )?;
            assert!(core::ptr::eq(
                nfc.qr_method()
                    .ok_or(CryptoErrorReason::InvalidProviderOutput)?,
                &method
            ));
            assert!(nfc.native_carrier().is_none());
            let selected = ReaderTransportPlan::Nfc(&nfc);
            selected.bind_transcript(transcript)?;
            let (native, observed) = Native::new([data(support::DEVICE1, None)]);
            let mut factory = Factory::new(
                native,
                context,
                Expected::Nfc {
                    command: 255,
                    response: 256,
                },
            );
            let mut control = Control::default();
            let mut session = ReaderSession::open_on(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                &selected,
                &mut factory,
                &mut control,
            )?;
            assert_eq!(factory.calls.get(), 1);
            assert_eq!(observed.borrow().opened, 1);
            let reply = session.request(&ReallyMeCrypto, b"reader-request-1", &mut control)?;
            assert_eq!(
                reply.plaintext().map(|p| p.as_slice()),
                Some(b"device-response-1".as_slice())
            );
            session.finish(&mut control)?;
            assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
            assert_eq!(format!("{selected:?}"), "ReaderTransportPlan(REDACTED)");
            assert_eq!(format!("{nfc:?}"), "NfcReaderPlan(REDACTED)");
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn both_ble_roles_reach_native_factory_with_their_actual_context() -> Result<(), TestError> {
    for role in [
        ReaderBleRole::CentralClient,
        ReaderBleRole::PeripheralServer,
    ] {
        with_context(
            IsoEncodingProfile::Edition2Draft,
            ProximityHandoverMethod::Qr,
            false,
            |context| {
                let methods = context
                    .engagement()
                    .retrieval_methods()
                    .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
                let method = methods
                    .methods()?
                    .next()
                    .ok_or(CryptoErrorReason::InvalidProviderOutput)??;
                let ble = BleGattReaderPlan::from_qr(
                    context,
                    &method,
                    role,
                    NativeBleCapabilities::new(true, true),
                )?;
                let selected = ReaderTransportPlan::BleGatt(&ble);
                // The reader key is independent input; only its actual transcript context
                // may be paired with the chosen native transport plan.
                support::with_transcript(IsoEncodingProfile::Edition2Draft, |original| {
                    let transcript =
                        encode_proximity_transcript::<4096>(context, original.reader_key())?;
                    let (native, observed) = Native::new([status(20)]);
                    let mut factory = Factory::new(native, context, Expected::Ble(role));
                    let mut control = Control::default();
                    let mut session = ReaderSession::open_on(
                        input()?,
                        &transcript,
                        &ReallyMeCrypto,
                        &ReallyMeCrypto,
                        &selected,
                        &mut factory,
                        &mut control,
                    )?;
                    let reply =
                        session.request(&ReallyMeCrypto, b"synthetic-request", &mut control)?;
                    assert!(reply.plaintext().is_none());
                    assert_eq!(factory.calls.get(), 1);
                    assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
                    Ok(())
                })
            },
        )?;
    }
    Ok(())
}

#[test]
fn native_nfc_capture_retains_actual_carrier_and_rejects_qr_projection_substitution()
-> Result<(), TestError> {
    let carrier = NfcCarrierConfiguration::from_native_record(
        b"iso.org:18013:nfc",
        b"nfc",
        b"nfc",
        &[1, 3, 1, 255, 255, 4, 2, 1, 0, 0],
    )?;
    for capture in [
        ProximityHandoverMethod::NfcStatic,
        ProximityHandoverMethod::NfcNegotiated,
    ] {
        with_context(IsoEncodingProfile::Iso2021, capture, false, |context| {
            let nfc = NfcReaderPlan::from_native_handover(
                context,
                &carrier,
                NativeNfcCapabilities::new(512, 1024, true)?,
            )?;
            assert!(core::ptr::eq(nfc.context(), context));
            assert!(core::ptr::eq(
                nfc.native_carrier()
                    .ok_or(CryptoErrorReason::InvalidProviderOutput)?,
                &carrier
            ));
            assert!(nfc.qr_method().is_none());
            assert_eq!(nfc.exchange().command_data_bytes(), 512);
            assert_eq!(nfc.exchange().response_data_bytes(), 1024);
            with_transcript(IsoEncodingProfile::Iso2021, |original| {
                let transcript =
                    encode_proximity_transcript::<4096>(context, original.reader_key())?;
                let selected = ReaderTransportPlan::Nfc(&nfc);
                let (native, observed) = Native::new([status(20)]);
                let mut factory = Factory::new(
                    native,
                    context,
                    Expected::Nfc {
                        command: 512,
                        response: 1024,
                    },
                );
                let mut control = Control::default();
                let mut session = ReaderSession::open_on(
                    input()?,
                    &transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                    &selected,
                    &mut factory,
                    &mut control,
                )?;
                session.request(&ReallyMeCrypto, b"synthetic-request", &mut control)?;
                assert_eq!(factory.calls.get(), 1);
                assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
                Ok(())
            })?;
            Ok(())
        })?;
    }
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        assert_eq!(
            NfcReaderPlan::from_native_handover(
                transcript.context(),
                &carrier,
                NativeNfcCapabilities::new(255, 256, false)?
            )
            .err()
            .map(|e| e.reason()),
            Some(TransportPlanErrorReason::AcquisitionMismatch)
        );
        Ok(())
    })
}

#[test]
fn equal_bytes_from_another_actual_context_do_not_invoke_provider_or_factory()
-> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        with_transcript(IsoEncodingProfile::Iso2021, |other| {
            assert_eq!(transcript.as_encoded(), other.as_encoded());
            let context = other.context();
            let methods = context
                .engagement()
                .retrieval_methods()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
            let method = methods
                .methods()?
                .next()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)??;
            assert_eq!(
                NfcReaderPlan::from_qr(
                    transcript.context(),
                    &method,
                    NativeNfcCapabilities::new(255, 256, false)?
                )
                .err()
                .map(|e| e.reason()),
                Some(TransportPlanErrorReason::AcquisitionMismatch)
            );
            let nfc = NfcReaderPlan::from_qr(
                context,
                &method,
                NativeNfcCapabilities::new(255, 256, false)?,
            )?;
            let selected = ReaderTransportPlan::Nfc(&nfc);
            assert_eq!(
                selected
                    .bind_transcript(transcript)
                    .err()
                    .map(|e| e.reason()),
                Some(TransportPlanErrorReason::TranscriptMismatch)
            );
            let (native, observed) = Native::new([]);
            let mut factory = Factory::new(
                native,
                context,
                Expected::Nfc {
                    command: 255,
                    response: 256,
                },
            );
            let mut control = Control::default();
            let provider = InspectHkdf::default();
            let error = ReaderSession::open_on(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &provider,
                &selected,
                &mut factory,
                &mut control,
            )
            .err()
            .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
            assert_eq!(
                error.reason(),
                SessionErrorReason::Plan(TransportPlanErrorReason::TranscriptMismatch.into())
            );
            assert_eq!(factory.calls.get(), 0);
            assert_eq!(provider.0.get(), 0);
            assert_eq!(control.checks, 0);
            assert_eq!(observed.borrow().opened, 0);
            Ok(())
        })
    })
}

#[derive(Default)]
struct InspectHkdf(std::cell::Cell<usize>);
impl HkdfSha256Provider for InspectHkdf {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        _: &HkdfInput,
        _: Option<&[u8]>,
        _: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        self.0.set(
            self.0
                .get()
                .checked_add(1)
                .ok_or(CryptoErrorReason::InvalidProviderOutput)?,
        );
        Err(CryptoErrorReason::KeyDerivationFailed.into())
    }
}

#[test]
fn a_ble_entry_cannot_be_interpreted_as_qr_nfc_options() -> Result<(), TestError> {
    with_context(
        IsoEncodingProfile::Iso2021,
        ProximityHandoverMethod::Qr,
        false,
        |context| {
            let methods = context
                .engagement()
                .retrieval_methods()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
            let method = methods
                .methods()?
                .next()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)??;
            assert_eq!(
                NfcReaderPlan::from_qr(
                    context,
                    &method,
                    NativeNfcCapabilities::new(255, 256, false)?
                )
                .err()
                .map(|e| e.reason()),
                Some(TransportPlanErrorReason::UnsupportedMethod)
            );
            Ok(())
        },
    )
}
