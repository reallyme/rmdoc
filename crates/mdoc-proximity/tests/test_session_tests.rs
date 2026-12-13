// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Session sequencing and native ownership over independent fixed cipher answers.
mod session_support;
mod support;
use mdoc_core::{
    IsoEncodingProfile, SessionData, SessionStatusKind, UnverifiedSessionEstablishment,
};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_proximity::{
    ChannelClose, ProximityTransportError, ReaderSession, ReaderSessionState, SessionCloseReason,
    SessionErrorReason,
};
use session_support::{Control, Native, data, status};
use support::{TestError, input, with_transcript};

#[test]
fn establishment_then_session_data_use_independent_known_answers() -> Result<(), TestError> {
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        with_transcript(profile, |transcript| {
            let (native, observed) =
                Native::new([data(support::DEVICE1, None), data(support::DEVICE2, None)]);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            assert_eq!(session.state(), ReaderSessionState::ReadyToEstablish);
            let reply = session.request(&ReallyMeCrypto, b"reader-request-1", &mut control)?;
            assert_eq!(
                reply.plaintext().map(|p| p.as_slice()),
                Some(b"device-response-1".as_slice())
            );
            assert_eq!(reply.peer_status(), None);
            assert_eq!(session.state(), ReaderSessionState::ReadyToRespond);
            let reply = session.request(&ReallyMeCrypto, b"reader-request-2", &mut control)?;
            assert_eq!(
                reply.plaintext().map(|p| p.as_slice()),
                Some(b"device-response-2".as_slice())
            );
            session.finish(&mut control)?;
            let observed = observed.borrow();
            assert_eq!(observed.sent.len(), 3);
            let first = UnverifiedSessionEstablishment::parse::<4096>(&observed.sent[0], profile)?;
            assert_eq!(
                first.reader_key().as_encoded(),
                transcript.reader_key().as_encoded()
            );
            assert_eq!(first.encrypted_request(), support::READER1);
            let next = SessionData::parse::<4096>(&observed.sent[1], profile)?;
            assert_eq!(next.encrypted_data(), Some(support::READER2));
            assert_eq!(observed.sent[2], status(20));
            assert_eq!(observed.closed, [ChannelClose::Graceful]);
            assert_eq!(
                session.state(),
                ReaderSessionState::Closed(SessionCloseReason::LocalTermination)
            );
            assert_eq!(format!("{session:?}"), "ReaderSession(REDACTED)");
            assert_eq!(format!("{reply:?}"), "SessionReply(REDACTED)");
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn all_terminal_statuses_close_and_data_with20_authenticates_first() -> Result<(), TestError> {
    for (code, kind) in [
        (10, SessionStatusKind::SessionEncryptionError),
        (11, SessionStatusKind::CborDecodingError),
        (20, SessionStatusKind::SessionTermination),
    ] {
        for include_data in [false, true] {
            if code != 20 && include_data {
                continue;
            }
            with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
                let response = if include_data {
                    data(support::DEVICE1, Some(code))
                } else {
                    status(code)
                };
                let (native, observed) = Native::new([response]);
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
                assert_eq!(reply.peer_status(), Some(kind));
                assert_eq!(reply.plaintext().is_some(), include_data);
                assert_eq!(
                    session.state(),
                    ReaderSessionState::Closed(SessionCloseReason::PeerStatus(kind))
                );
                assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
                assert_eq!(
                    session
                        .request(&ReallyMeCrypto, b"again", &mut control)
                        .err()
                        .map(|e| e.reason()),
                    Some(SessionErrorReason::Closed)
                );
                assert_eq!(
                    session.finish(&mut control).err().map(|e| e.reason()),
                    Some(SessionErrorReason::Closed)
                );
                assert_eq!(observed.borrow().sent.len(), 1);
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn malformed_and_tampered_terminal_messages_report_fixed_status_then_abort() -> Result<(), TestError>
{
    for (response, report) in [
        (vec![0xff], 11),
        (data(&[0; 32], Some(20)), 10),
        (data(support::DEVICE1, Some(10)), 11),
    ] {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
            let (native, observed) = Native::new([response]);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            assert!(
                session
                    .request(&ReallyMeCrypto, b"request", &mut control)
                    .is_err()
            );
            let observed = observed.borrow();
            assert_eq!(observed.sent.len(), 2);
            assert_eq!(observed.sent[1], status(report));
            assert_eq!(observed.closed, [ChannelClose::Abort]);
            assert_eq!(
                session.state(),
                ReaderSessionState::Closed(SessionCloseReason::Failure)
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn empty_optional_message_is_not_terminal_or_an_acceptance_claim() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let (native, observed) = Native::new([vec![0xa0]]);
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
        assert!(reply.plaintext().is_none());
        assert_eq!(reply.peer_status(), None);
        assert_eq!(session.state(), ReaderSessionState::ReadyToRespond);
        session.finish(&mut control)?;
        assert_eq!(observed.borrow().sent.last(), Some(&status(20)));
        Ok(())
    })
}

#[test]
fn unknown_status_and_uncertain_send_never_retry() -> Result<(), TestError> {
    for uncertain in [false, true] {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
            let (mut native, observed) = Native::new([status(99)]);
            native.send_error = uncertain.then_some(ProximityTransportError::DeliveryUnknown);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            let error = session
                .request(&ReallyMeCrypto, b"request", &mut control)
                .err()
                .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
            assert_eq!(
                error.reason(),
                if uncertain {
                    SessionErrorReason::Transport(ProximityTransportError::DeliveryUnknown)
                } else {
                    SessionErrorReason::UnrecognizedStatus
                }
            );
            assert_eq!(observed.borrow().sent.len(), 1);
            assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
            assert_eq!(
                session.abort().err().map(|e| e.reason()),
                Some(SessionErrorReason::Closed)
            );
            Ok(())
        })?;
    }
    Ok(())
}
