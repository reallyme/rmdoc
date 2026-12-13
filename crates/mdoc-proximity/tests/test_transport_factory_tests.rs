// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Factories never activate mismatched, cancelled or failed protocol owners.
mod plan_support;
mod session_support;
mod support;
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, HkdfInput, HkdfSha256Provider, ReallyMeCrypto, SecretBytes,
};
use mdoc_proximity::{
    ChannelClose, NativeNfcCapabilities, NfcReaderPlan, ProximityTransportError, ReaderSession,
    ReaderTransportPlan, SessionErrorReason, SessionInterruption,
};
use plan_support::{Expected, Factory};
use session_support::{Control, Native};
use support::{TestError, input, with_transcript};

#[test]
fn trusted_control_gates_derivation_preparation_and_activation() -> Result<(), TestError> {
    for at in 1..=3 {
        for reason in [
            SessionInterruption::Cancelled,
            SessionInterruption::Deadline,
            SessionInterruption::ClockUnavailable,
        ] {
            with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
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
                    NativeNfcCapabilities::new(255, 256, false)?,
                )?;
                let selected = ReaderTransportPlan::Nfc(&nfc);
                let (native, observed) = Native::new([]);
                let mut factory = Factory::new(
                    native,
                    context,
                    Expected::Nfc {
                        command: 255,
                        response: 256,
                    },
                );
                let mut control = Control {
                    checks: 0,
                    fail_at: Some(at),
                    reason: Some(reason),
                };
                let error = ReaderSession::open_on(
                    input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                    &selected,
                    &mut factory,
                    &mut control,
                )
                .err()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
                assert_eq!(error.reason(), SessionErrorReason::Interrupted(reason));
                assert_eq!(factory.calls.get(), usize::from(at > 1));
                assert_eq!(observed.borrow().opened, usize::from(at > 2));
                assert_eq!(observed.borrow().sent.len(), 0);
                if at > 1 {
                    assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
                } else {
                    assert!(observed.borrow().closed.is_empty());
                }
                drop(factory);
                assert_eq!(observed.borrow().dropped, 1);
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn first_or_second_hkdf_failure_never_prepares_or_activates_native_channel() -> Result<(), TestError>
{
    for fail in [1, 2] {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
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
                NativeNfcCapabilities::new(255, 256, false)?,
            )?;
            let selected = ReaderTransportPlan::Nfc(&nfc);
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
            let provider = FailedHkdf {
                calls: std::cell::Cell::new(0),
                fail,
            };
            assert!(matches!(
                ReaderSession::open_on(
                    input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &provider,
                    &selected,
                    &mut factory,
                    &mut control
                )
                .err()
                .map(|e| e.reason()),
                Some(SessionErrorReason::Cipher(_))
            ));
            assert_eq!(provider.calls.get(), fail);
            assert_eq!(factory.calls.get(), 0);
            assert_eq!(observed.borrow().opened, 0);
            assert!(observed.borrow().closed.is_empty());
            drop(factory);
            assert_eq!(observed.borrow().dropped, 1);
            Ok(())
        })?;
    }
    Ok(())
}

struct FailedHkdf {
    calls: std::cell::Cell<usize>,
    fail: usize,
}
impl HkdfSha256Provider for FailedHkdf {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        input: &HkdfInput,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        let count = self
            .calls
            .get()
            .checked_add(1)
            .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
        self.calls.set(count);
        if count == self.fail {
            Err(CryptoErrorReason::KeyDerivationFailed.into())
        } else {
            ReallyMeCrypto.derive_hkdf_sha256(input, salt, info)
        }
    }
}

#[test]
fn preparation_failure_and_interruption_drop_unactivated_handles_without_transmission()
-> Result<(), TestError> {
    for panic in [false, true] {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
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
                NativeNfcCapabilities::new(255, 256, false)?,
            )?;
            let selected = ReaderTransportPlan::Nfc(&nfc);
            let (native, observed) = Native::new([]);
            let mut factory = Factory::new(
                native,
                context,
                Expected::Nfc {
                    command: 255,
                    response: 256,
                },
            );
            factory.panic = panic;
            factory.error = Some(ProximityTransportError::Unavailable);
            let mut control = Control::default();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ReaderSession::open_on(
                    input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                    &selected,
                    &mut factory,
                    &mut control,
                )
                .map_err(TestError::from)
            }));
            if panic {
                assert!(result.is_err());
            } else {
                assert!(
                    matches!(result,Ok(Err(TestError::Session(error))) if error.reason()==SessionErrorReason::Transport(ProximityTransportError::Unavailable))
                );
            }
            assert_eq!(factory.calls.get(), 1);
            assert_eq!(observed.borrow().opened, 0);
            assert_eq!(observed.borrow().sent.len(), 0);
            assert_eq!(observed.borrow().dropped, 1);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn post_preparation_and_native_open_cleanup_failures_remain_separate_typed_metadata()
-> Result<(), TestError> {
    for interrupt in [false, true] {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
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
                NativeNfcCapabilities::new(255, 256, false)?,
            )?;
            let selected = ReaderTransportPlan::Nfc(&nfc);
            let (mut native, observed) = Native::new([]);
            native.close_error = Some(ProximityTransportError::CloseFailed);
            if !interrupt {
                native.open_error = Some(ProximityTransportError::Unavailable);
            }
            let mut factory = Factory::new(
                native,
                context,
                Expected::Nfc {
                    command: 255,
                    response: 256,
                },
            );
            let mut control = Control {
                checks: 0,
                fail_at: interrupt.then_some(2),
                reason: Some(SessionInterruption::Cancelled),
            };
            let error = ReaderSession::open_on(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                &selected,
                &mut factory,
                &mut control,
            )
            .err()
            .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
            assert_eq!(
                error.reason(),
                if interrupt {
                    SessionErrorReason::Interrupted(SessionInterruption::Cancelled)
                } else {
                    SessionErrorReason::Transport(ProximityTransportError::Unavailable)
                }
            );
            assert_eq!(
                error.cleanup_error(),
                Some(ProximityTransportError::CloseFailed)
            );
            assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
            assert_eq!(observed.borrow().dropped, 1);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn fresh_session_binds_generated_public_key_before_transport_use() -> Result<(), TestError> {
    use cose::containers::{
        AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, CryptoAgreementKeyProvider,
        OptionalKeyPolicy, PeerCurve,
    };
    use mdoc_crypto::P256AgreementKey;

    with_transcript(IsoEncodingProfile::Iso2021, |original| {
        let context = original.context();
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
            NativeNfcCapabilities::new(255, 256, false)?,
        )?;
        let selected = ReaderTransportPlan::Nfc(&nfc);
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
        mdoc_proximity::with_fresh_reader_session(
            &selected,
            &mut factory,
            &ReallyMeCrypto,
            &mut FixedEntropy,
            &mut control,
            |session, pair, control| -> Result<(), TestError> {
                let transcript = session.active_transcript()?;
                assert!(core::ptr::eq(transcript.context(), context));
                assert_ne!(
                    transcript.reader_key().as_encoded(),
                    original.reader_key().as_encoded()
                );
                let public = AgreementKey::from_slice(
                    transcript.reader_key().unverified_key_cbor(),
                    AgreementKeyPolicy {
                        allowed_curves: &[PeerCurve::P256],
                        optional_parameters: OptionalKeyPolicy::IsoPeer,
                        ec2_encoding: AgreementEc2EncodingPolicy::FullCoordinatesOnly,
                    },
                    &CryptoAgreementKeyProvider,
                )
                .map_err(|_| CryptoErrorReason::InvalidProviderOutput)?;
                assert_eq!(
                    public.public_material(),
                    pair.public_key().as_sec1_uncompressed()
                );
                session.finish(control)?;
                Ok(())
            },
        )
        .map_err(|_| CryptoErrorReason::InvalidProviderOutput)??;
        assert_eq!(factory.calls.get(), 1);
        assert_eq!(observed.borrow().opened, 1);
        assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
        Ok(())
    })
}

struct FixedEntropy;

impl mdoc_crypto::EntropySource for FixedEntropy {
    fn fill_candidate(&mut self, scalar: &mut [u8; 32]) -> Result<(), CryptoError> {
        scalar.fill(7);
        Ok(())
    }
}
