// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cancellation, partial delivery and channel cleanup never permit session reuse.
mod session_support;
mod support;
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::ReallyMeCrypto;
use mdoc_proximity::{
    ChannelClose, ProximityTransportError, ReaderSession, ReaderSessionState, SessionCloseReason,
    SessionErrorReason, SessionInterruption,
};
use session_support::{Control, Native, data};
use support::{TestError, input, with_transcript};

#[test]
fn control_is_checked_before_and_after_every_native_boundary() -> Result<(), TestError> {
    for at in 1..=8 {
        for reason in [
            SessionInterruption::Cancelled,
            SessionInterruption::Deadline,
            SessionInterruption::ClockUnavailable,
        ] {
            with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
                let (native, observed) = Native::new([data(support::DEVICE1, None)]);
                let mut control = Control {
                    checks: 0,
                    fail_at: Some(at),
                    reason: Some(reason),
                };
                match ReaderSession::open(
                    input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                    native,
                    &mut control,
                ) {
                    Ok(mut session) => {
                        let error = session
                            .request(&ReallyMeCrypto, b"request", &mut control)
                            .err()
                            .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
                        assert_eq!(error.reason(), SessionErrorReason::Interrupted(reason));
                        assert_eq!(
                            session.state(),
                            ReaderSessionState::Closed(SessionCloseReason::Failure)
                        );
                    }
                    Err(error) => {
                        assert!(at <= 2);
                        assert_eq!(error.reason(), SessionErrorReason::Interrupted(reason));
                    }
                }
                let observed = observed.borrow();
                assert_eq!(observed.closed, [ChannelClose::Abort]);
                assert_eq!(observed.dropped, 1);
                assert_eq!(observed.opened, usize::from(at > 1));
                assert_eq!(observed.sent.len(), usize::from(at > 4));
                assert_eq!(observed.received, usize::from(at > 6));
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn all_native_failure_stages_release_and_preserve_cleanup_failures() -> Result<(), TestError> {
    for stage in 0..3 {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
            let (mut native, observed) = Native::new([data(support::DEVICE1, None)]);
            let primary = match stage {
                0 => {
                    native.open_error = Some(ProximityTransportError::Unavailable);
                    ProximityTransportError::Unavailable
                }
                1 => {
                    native.send_error = Some(ProximityTransportError::DeliveryUnknown);
                    ProximityTransportError::DeliveryUnknown
                }
                _ => {
                    native.receive_error = Some(ProximityTransportError::Disconnected);
                    ProximityTransportError::Disconnected
                }
            };
            native.close_error = Some(ProximityTransportError::CloseFailed);
            let mut control = Control::default();
            let error = match ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            ) {
                Ok(mut session) => session
                    .request(&ReallyMeCrypto, b"request", &mut control)
                    .err()
                    .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?,
                Err(error) => error,
            };
            assert_eq!(error.reason(), SessionErrorReason::Transport(primary));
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
fn native_interruption_leaves_closed_session_and_destroys_channel() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let (mut native, observed) = Native::new([]);
        native.panic_send = true;
        let mut control = Control::default();
        let mut session = ReaderSession::open(
            input()?,
            transcript,
            &ReallyMeCrypto,
            &ReallyMeCrypto,
            native,
            &mut control,
        )?;
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            session.request(&ReallyMeCrypto, b"request", &mut control)
        }));
        assert!(interrupted.is_err());
        assert_eq!(
            session.state(),
            ReaderSessionState::Closed(SessionCloseReason::Interrupted)
        );
        assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
        assert_eq!(observed.borrow().dropped, 1);
        assert_eq!(
            session.abort().err().map(|e| e.reason()),
            Some(SessionErrorReason::Closed)
        );
        Ok(())
    })
}

#[test]
fn native_end_is_terminal_without_fabricating_session_data_or_identity() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let (mut native, observed) = Native::new([]);
        native.end = true;
        let mut control = Control::default();
        let mut session = ReaderSession::open(
            input()?,
            transcript,
            &ReallyMeCrypto,
            &ReallyMeCrypto,
            native,
            &mut control,
        )?;
        let reply = session.request(&ReallyMeCrypto, b"request", &mut control)?;
        assert!(reply.peer_transport_ended());
        assert!(reply.plaintext().is_none());
        assert_eq!(reply.peer_status(), None);
        assert_eq!(
            session.state(),
            ReaderSessionState::Closed(SessionCloseReason::PeerTransportEnd)
        );
        assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
        assert_eq!(observed.borrow().dropped, 1);
        Ok(())
    })
}

#[test]
fn drop_and_pre_establishment_finish_release_without_sending_status() -> Result<(), TestError> {
    for explicit in [false, true] {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
            let (native, observed) = Native::new([]);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            if explicit {
                session.finish(&mut control)?;
            }
            drop(session);
            let observed = observed.borrow();
            assert!(observed.sent.is_empty());
            assert_eq!(observed.closed, [ChannelClose::Abort]);
            assert_eq!(observed.dropped, 1);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn wire_limit_after_encryption_is_terminal_without_native_delivery() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let (native, observed) = Native::new([]);
        let mut control = Control::default();
        let mut session = ReaderSession::open(
            input()?,
            transcript,
            &ReallyMeCrypto,
            &ReallyMeCrypto,
            native,
            &mut control,
        )?;
        let plaintext = zeroize::Zeroizing::new(vec![0; mdoc_crypto::MAX_PLAINTEXT_BYTES]);
        let error = session
            .request(&ReallyMeCrypto, &plaintext, &mut control)
            .err()
            .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
        assert_eq!(error.reason(), SessionErrorReason::MessageTooLarge);
        assert_eq!(observed.borrow().sent.len(), 0);
        assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
        Ok(())
    })
}
