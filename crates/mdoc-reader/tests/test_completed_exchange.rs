// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed request delivery owns the exact reply after successful terminal cleanup.
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "../../mdoc-mdl/tests/support/create_profile.rs"]
mod create_profile;
#[path = "support/create_batch_exchange.rs"]
mod exchange;
#[path = "../../mdoc-mdl/tests/support/create_session_age.rs"]
mod holder;
#[path = "../../mdoc-proximity/tests/session_support/mod.rs"]
mod session_support;
#[path = "../../mdoc-mdl/tests/support/mod.rs"]
mod support;
use mdoc_core::{IsoEncodingProfile as Profile, SessionStatusKind};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_proximity::{
    ChannelClose, ProximityTransportError, ReaderSession, ReaderSessionState, SessionErrorReason,
    SessionInterruption,
};
use mdoc_reader::{
    CompletedReaderExchange, DeliveredReaderResponse, ExchangeError, ReaderRequest,
    complete_reader_request,
};
use session_support::{Control, Native};
use support::TestError;
const EMPTY: &[u8] = include_bytes!("../../../fuzz/seeds/device_response/normal-empty");
static_assertions::assert_not_impl_any!(CompletedReaderExchange<'static>:Clone,Copy);
static_assertions::assert_not_impl_any!(DeliveredReaderResponse<'static>:Clone,Copy);
static_assertions::assert_impl_all!(CompletedReaderExchange<'static>:zeroize::ZeroizeOnDrop);

#[test]
fn generated_requests_preserve_sent_bytes_and_scoped_original_owners() -> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        for terminal in [None, Some(20)] {
            holder::with_session(profile, |transcript| {
                exchange::with_request(profile, |request| {
                    let (native, observed) =
                        Native::new([exchange::message(transcript, EMPTY, terminal)?]);
                    let mut control = Control::default();
                    let mut session = ReaderSession::open(
                        exchange::input()?,
                        transcript,
                        &ReallyMeCrypto,
                        &ReallyMeCrypto,
                        native,
                        &mut control,
                    )
                    .map_err(|_| TestError::Missing)?;
                    let completed = complete_reader_request(
                        &mut session,
                        ReaderRequest::Unsigned(request),
                        &ReallyMeCrypto,
                        &mut control,
                    )
                    .map_err(|_| TestError::Missing)?;
                    assert!(matches!(session.state(), ReaderSessionState::Closed(_)));
                    assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
                    assert_eq!(
                        &*exchange::sent_plaintext(transcript, &observed.borrow().sent[0])?,
                        request.as_encoded()
                    );
                    assert_eq!(
                        format!("{completed:?}"),
                        "CompletedReaderExchange(REDACTED)"
                    );
                    completed
                        .with_response(&mut control, |delivered, _| {
                            assert!(core::ptr::eq(delivered.request(), request));
                            assert!(core::ptr::eq(delivered.transcript(), transcript));
                            assert_eq!(delivered.response().as_encoded(), EMPTY);
                            assert_eq!(
                                format!("{delivered:?}"),
                                "DeliveredReaderResponse(REDACTED)"
                            );
                        })
                        .map_err(|_| TestError::Missing)?;
                    Ok(())
                })
            })?;
        }
    }
    Ok(())
}
#[test]
fn profile_failure_precedes_send_and_native_failures_never_create_receipts() -> Result<(), TestError>
{
    holder::with_session(Profile::Iso2021, |transcript| {
        exchange::with_request(Profile::Edition2Draft, |request| {
            let (native, observed) = Native::new([]);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                exchange::input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )
            .map_err(|_| TestError::Missing)?;
            assert!(matches!(
                complete_reader_request(
                    &mut session,
                    ReaderRequest::Unsigned(request),
                    &ReallyMeCrypto,
                    &mut control
                ),
                Err(ExchangeError::SessionProfileMismatch)
            ));
            assert!(observed.borrow().sent.is_empty());
            assert!(matches!(
                session.state(),
                ReaderSessionState::ReadyToEstablish
            ));
            Ok(())
        })?;
        exchange::with_request(Profile::Iso2021, |request| {
            for fault in 0..3 {
                let (mut native, observed) =
                    Native::new([exchange::message(transcript, EMPTY, None)?]);
                match fault {
                    0 => native.send_error = Some(ProximityTransportError::DeliveryUnknown),
                    1 => native.close_error = Some(ProximityTransportError::Disconnected),
                    _ => native.send_error_at = Some(2),
                }
                let mut control = Control::default();
                let mut session = ReaderSession::open(
                    exchange::input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                    native,
                    &mut control,
                )
                .map_err(|_| TestError::Missing)?;
                assert!(matches!(
                    complete_reader_request(
                        &mut session,
                        ReaderRequest::Unsigned(request),
                        &ReallyMeCrypto,
                        &mut control
                    ),
                    Err(ExchangeError::Session(_))
                ));
                assert_eq!(observed.borrow().closed.len(), 1);
                assert!(matches!(session.state(), ReaderSessionState::Closed(_)));
                assert_eq!(observed.borrow().sent.len(), if fault == 0 { 1 } else { 2 });
            }
            Ok(())
        })
    })
}
#[test]
fn absent_peer_failure_malformed_and_late_control_never_deliver() -> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        holder::with_session(profile, |transcript| {
            exchange::with_request(profile, |request| {
                for status in [10, 11, 20] {
                    let (native, _) = Native::new([session_support::status(status)]);
                    let mut control = Control::default();
                    let mut session = ReaderSession::open(
                        exchange::input()?,
                        transcript,
                        &ReallyMeCrypto,
                        &ReallyMeCrypto,
                        native,
                        &mut control,
                    )
                    .map_err(|_| TestError::Missing)?;
                    let error = complete_reader_request(
                        &mut session,
                        ReaderRequest::Unsigned(request),
                        &ReallyMeCrypto,
                        &mut control,
                    )
                    .err()
                    .ok_or(TestError::Missing)?;
                    assert!(matches!(
                        (status, error),
                        (
                            10,
                            ExchangeError::PeerSessionFailure(
                                SessionStatusKind::SessionEncryptionError
                            )
                        ) | (
                            11,
                            ExchangeError::PeerSessionFailure(SessionStatusKind::CborDecodingError)
                        ) | (20, ExchangeError::NoResponse)
                    ));
                }
                // Every truncation is encrypted correctly; rejection must come from the actual
                // bounded response parser rather than merely failing the session AEAD tag.
                for end in 0..EMPTY.len() {
                    let (native, observed) =
                        Native::new([exchange::message(transcript, &EMPTY[..end], None)?]);
                    let mut control = Control::default();
                    let mut session = ReaderSession::open(
                        exchange::input()?,
                        transcript,
                        &ReallyMeCrypto,
                        &ReallyMeCrypto,
                        native,
                        &mut control,
                    )
                    .map_err(|_| TestError::Missing)?;
                    assert!(
                        complete_reader_request(
                            &mut session,
                            ReaderRequest::Unsigned(request),
                            &ReallyMeCrypto,
                            &mut control
                        )
                        .is_err()
                    );
                    assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
                }
                let (native, _) = Native::new([exchange::message(transcript, EMPTY, None)?]);
                let mut control = Control::default();
                let mut session = ReaderSession::open(
                    exchange::input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                    native,
                    &mut control,
                )
                .map_err(|_| TestError::Missing)?;
                let completed = complete_reader_request(
                    &mut session,
                    ReaderRequest::Unsigned(request),
                    &ReallyMeCrypto,
                    &mut control,
                )
                .map_err(|_| TestError::Missing)?;
                control.fail_at = control.checks.checked_add(2);
                control.reason = Some(SessionInterruption::Deadline);
                let mut called = false;
                assert!(
                    matches!(completed.with_response(&mut control,|_,_|called=true),Err(ExchangeError::Session(e)) if e.reason()==SessionErrorReason::Interrupted(SessionInterruption::Deadline))
                );
                assert!(!called);
                Ok(())
            })
        })?;
    }
    Ok(())
}

#[path = "support/create_signed_batch_request.rs"]
mod signing;
#[test]
fn signed_request_delivery_rejects_unsigned_bypass_and_foreign_session() -> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        holder::with_session(profile, |transcript| {
            exchange::with_request(profile, |request| {
                let (native, observed) = Native::new([exchange::message(transcript, EMPTY, None)?]);
                let mut control = Control::default();
                let mut session = ReaderSession::open(
                    exchange::input()?,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                    native,
                    &mut control,
                )
                .map_err(|_| TestError::Missing)?;
                let signed = signing::signed(&session, request)?;
                assert!(signed.request().has_reader_authentication());
                assert!(matches!(
                    complete_reader_request(
                        &mut session,
                        ReaderRequest::Unsigned(signed.request()),
                        &ReallyMeCrypto,
                        &mut control
                    ),
                    Err(ExchangeError::UnsupportedRequest)
                ));
                assert!(observed.borrow().sent.is_empty());
                holder::with_session(profile, |other_transcript| {
                    let (native, observed) = Native::new([]);
                    let mut other = ReaderSession::open(
                        exchange::input()?,
                        other_transcript,
                        &ReallyMeCrypto,
                        &ReallyMeCrypto,
                        native,
                        &mut control,
                    )
                    .map_err(|_| TestError::Missing)?;
                    assert!(matches!(
                        complete_reader_request(
                            &mut other,
                            ReaderRequest::Authenticated(&signed),
                            &ReallyMeCrypto,
                            &mut control
                        ),
                        Err(ExchangeError::Session(_))
                    ));
                    assert!(observed.borrow().sent.is_empty());
                    Ok(())
                })?;
                let completed = complete_reader_request(
                    &mut session,
                    ReaderRequest::Authenticated(&signed),
                    &ReallyMeCrypto,
                    &mut control,
                )
                .map_err(|_| TestError::Missing)?;
                assert_eq!(
                    &*exchange::sent_plaintext(transcript, &observed.borrow().sent[0])?,
                    signed.request().as_encoded()
                );
                completed
                    .with_response(&mut control, |delivery, _| {
                        assert!(core::ptr::eq(delivery.request(), signed.request()));
                        assert!(delivery.request().has_reader_authentication());
                    })
                    .map_err(|_| TestError::Missing)?;
                Ok(())
            })
        })?;
    }
    Ok(())
}

#[test]
fn every_completion_control_boundary_rejects_without_a_receipt() -> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        for terminal in [None, Some(20)] {
            holder::with_session(profile, |transcript| {
                exchange::with_request(profile, |request| {
                    let mut operation_checks = 0;
                    for offset in 0..32 {
                        let (native, observed) =
                            Native::new([exchange::message(transcript, EMPTY, terminal)?]);
                        let mut control = Control::default();
                        let mut session = ReaderSession::open(
                            exchange::input()?,
                            transcript,
                            &ReallyMeCrypto,
                            &ReallyMeCrypto,
                            native,
                            &mut control,
                        )
                        .map_err(|_| TestError::Missing)?;
                        let start = control.checks;
                        if offset > 0 {
                            control.fail_at = start.checked_add(offset);
                            control.reason = Some(SessionInterruption::Cancelled);
                        }
                        let result = complete_reader_request(
                            &mut session,
                            ReaderRequest::Unsigned(request),
                            &ReallyMeCrypto,
                            &mut control,
                        );
                        if offset == 0 {
                            operation_checks = control
                                .checks
                                .checked_sub(start)
                                .ok_or(TestError::Missing)?;
                            assert!(operation_checks > 0 && operation_checks < 32);
                            assert!(result.is_ok());
                        } else {
                            assert!(
                                matches!(result,Err(ExchangeError::Session(e)) if e.reason()==SessionErrorReason::Interrupted(SessionInterruption::Cancelled))
                            );
                            assert_eq!(observed.borrow().closed.len(), 1);
                            assert!(matches!(session.state(), ReaderSessionState::Closed(_)));
                            if offset == operation_checks {
                                break;
                            }
                        }
                    }
                    Ok(())
                })
            })?;
        }
    }
    Ok(())
}
