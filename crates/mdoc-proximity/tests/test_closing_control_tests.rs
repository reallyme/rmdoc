// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Successful response delivery cannot precede final native cleanup/control gates.
mod response_support;
mod session_support;
mod support;
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::ReallyMeCrypto;
use mdoc_proximity::{
    ChannelClose, ProximityTransportError, ReaderSession, ReaderSessionState, SessionCloseReason,
    SessionErrorReason, SessionInterruption,
};
use response_support::{NORMAL, message};
use session_support::{Control, Native, status};
use support::{TestError, input, with_transcript};

#[test]
fn cancellation_before_or_during_terminal_close_never_exposes_response() -> Result<(), TestError> {
    for decoded in [false, true] {
        for at in [8, 9] {
            for close_fails in [false, true] {
                for reason in [
                    SessionInterruption::Cancelled,
                    SessionInterruption::Deadline,
                    SessionInterruption::ClockUnavailable,
                ] {
                    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
                        let (mut native, observed) = Native::new([message(NORMAL, 1, Some(20))?]);
                        native.close_error =
                            close_fails.then_some(ProximityTransportError::CloseFailed);
                        let mut control = Control {
                            checks: 0,
                            fail_at: Some(at),
                            reason: Some(reason),
                        };
                        let mut session = ReaderSession::open(
                            input()?,
                            transcript,
                            &ReallyMeCrypto,
                            &ReallyMeCrypto,
                            native,
                            &mut control,
                        )?;
                        let error = if decoded {
                            session
                                .request_response(&ReallyMeCrypto, b"request", &mut control)
                                .err()
                        } else {
                            session
                                .request(&ReallyMeCrypto, b"request", &mut control)
                                .err()
                        }
                        .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
                        assert_eq!(error.reason(), SessionErrorReason::Interrupted(reason));
                        assert_eq!(
                            error.cleanup_error(),
                            close_fails.then_some(ProximityTransportError::CloseFailed)
                        );
                        assert_eq!(
                            session.state(),
                            ReaderSessionState::Closed(SessionCloseReason::Failure)
                        );
                        assert_eq!(
                            observed.borrow().closed,
                            [if at == 8 {
                                ChannelClose::Abort
                            } else {
                                ChannelClose::Graceful
                            }]
                        );
                        assert_eq!(observed.borrow().dropped, 1);
                        assert_eq!(observed.borrow().sent.len(), 1);
                        assert_eq!(
                            session.finish(&mut control).err().map(|e| e.reason()),
                            Some(SessionErrorReason::Closed)
                        );
                        Ok(())
                    })?;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn local_finish_reports_late_interruption_and_cleanup_failure_independently()
-> Result<(), TestError> {
    for close_fails in [false, true] {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
            let (mut native, observed) = Native::new([message(NORMAL, 1, None)?]);
            native.close_error = close_fails.then_some(ProximityTransportError::CloseFailed);
            let mut control = Control {
                checks: 0,
                fail_at: Some(11),
                reason: Some(SessionInterruption::Deadline),
            };
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            session.request_response(&ReallyMeCrypto, b"request", &mut control)?;
            let error = session
                .finish(&mut control)
                .err()
                .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
            assert_eq!(
                error.reason(),
                SessionErrorReason::Interrupted(SessionInterruption::Deadline)
            );
            assert_eq!(
                error.cleanup_error(),
                close_fails.then_some(ProximityTransportError::CloseFailed)
            );
            assert_eq!(
                session.state(),
                ReaderSessionState::Closed(SessionCloseReason::Failure)
            );
            assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
            assert_eq!(observed.borrow().sent.last(), Some(&status(20)));
            assert_eq!(observed.borrow().dropped, 1);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn native_close_unwind_cannot_leave_a_successful_terminal_disposition() -> Result<(), TestError> {
    for action in 0..4 {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
            let (mut native, observed) = Native::new([message(
                NORMAL,
                1,
                if action < 2 { Some(20) } else { None },
            )?]);
            native.panic_close = true;
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            if action == 2 {
                session.request_response(&ReallyMeCrypto, b"request", &mut control)?;
            }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match action {
                0 => session
                    .request(&ReallyMeCrypto, b"request", &mut control)
                    .map(|_| ()),
                1 => session
                    .request_response(&ReallyMeCrypto, b"request", &mut control)
                    .map(|_| ()),
                2 => session.finish(&mut control),
                _ => session.abort(),
            }));
            assert!(result.is_err());
            assert_eq!(
                session.state(),
                ReaderSessionState::Closed(SessionCloseReason::Interrupted)
            );
            assert_eq!(
                observed.borrow().closed,
                [if action == 3 {
                    ChannelClose::Abort
                } else {
                    ChannelClose::Graceful
                }]
            );
            assert_eq!(observed.borrow().dropped, 1);
            assert_eq!(
                session.abort().err().map(|e| e.reason()),
                Some(SessionErrorReason::Closed)
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn fallible_close_failure_is_not_reported_as_successful_local_or_peer_termination()
-> Result<(), TestError> {
    for action in 0..3 {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
            let (mut native, observed) = Native::new([message(NORMAL, 1, Some(20))?]);
            native.close_error = Some(ProximityTransportError::CloseFailed);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            let error = match action {
                0 => session
                    .request_response(&ReallyMeCrypto, b"request", &mut control)
                    .err(),
                1 => session.finish(&mut control).err(),
                _ => session.abort().err(),
            }
            .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
            assert_eq!(
                error.reason(),
                SessionErrorReason::Transport(ProximityTransportError::CloseFailed)
            );
            assert_eq!(
                session.state(),
                ReaderSessionState::Closed(SessionCloseReason::Failure)
            );
            assert_eq!(observed.borrow().closed.len(), 1);
            assert_eq!(observed.borrow().dropped, 1);
            Ok(())
        })?;
    }
    Ok(())
}
