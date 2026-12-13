// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AEAD plaintext and complete unverified document envelopes retain actual owners.
mod response_support;
mod session_support;
mod support;
use mdoc_core::{
    IsoEncodingProfile, ResponseStatus, SessionData, SessionStatusKind,
    UnverifiedSessionEstablishment,
};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_proximity::{
    ChannelClose, ReaderSession, ReaderSessionState, SessionCloseReason, UnverifiedSessionResponse,
};
use response_support::{NORMAL, message};
use session_support::{Control, Native, status};
use support::{TestError, input, with_transcript};
static_assertions::assert_impl_all!(UnverifiedSessionResponse<'static>:zeroize::ZeroizeOnDrop);
static_assertions::assert_not_impl_any!(UnverifiedSessionResponse<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn independent_cipher_answer_and_exact_document_bytes_are_preserved() -> Result<(), TestError> {
    assert_eq!(
        response_support::ciphertext(NORMAL, 1)?.as_slice(),
        response_support::NORMAL_CIPHER
    );
    assert_eq!(
        response_support::ciphertext(NORMAL, 2)?.as_slice(),
        response_support::NORMAL_CIPHER2
    );
    let cases: &[(&[u8], usize)] = &[
        (NORMAL, 0),
        (
            include_bytes!("../../../fuzz/seeds/device_response/signature-document"),
            1,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/mac-document"),
            1,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/repeated-types"),
            2,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/document-errors"),
            0,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/future-minor"),
            0,
        ),
    ];
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        for (body, documents) in cases {
            for terminal in [false, true] {
                with_transcript(profile, |transcript| {
                    // COSE carriers in these fixtures have synthetic unverified contents.
                    // AEAD and wire shape cannot turn them into authenticated documents.
                    let (native, observed) =
                        Native::new([message(body, 1, terminal.then_some(20))?]);
                    let mut control = Control::default();
                    let mut session = ReaderSession::open(
                        input()?,
                        transcript,
                        &ReallyMeCrypto,
                        &ReallyMeCrypto,
                        native,
                        &mut control,
                    )?;
                    let reply = session.request_response(
                        &ReallyMeCrypto,
                        b"reader-request-1",
                        &mut control,
                    )?;
                    assert!(core::ptr::eq(reply.transcript(), transcript));
                    let response = reply
                        .device_response()?
                        .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
                    assert_eq!(response.as_encoded(), *body);
                    assert_eq!(response.document_count(), *documents);
                    assert_eq!(response.encoding_profile(), profile);
                    assert_eq!(
                        reply.session_reply().plaintext().map(|p| p.as_slice()),
                        Some(*body)
                    );
                    assert_eq!(
                        reply.session_reply().peer_status(),
                        terminal.then_some(SessionStatusKind::SessionTermination)
                    );
                    assert_eq!(format!("{reply:?}"), "UnverifiedSessionResponse(REDACTED)");
                    if !terminal {
                        session.finish(&mut control)?;
                    }
                    assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
                    // The protected body remains valid after channel and key destruction.
                    assert_eq!(
                        reply
                            .device_response()?
                            .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?
                            .as_encoded(),
                        *body
                    );
                    Ok(())
                })?;
            }
        }
    }
    Ok(())
}

#[test]
fn decoding_views_do_not_advance_counters_and_multiple_replies_keep_their_owners()
-> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let body = include_bytes!("../../../fuzz/seeds/device_response/signature-document");
        let (native, observed) =
            Native::new([message(NORMAL, 1, None)?, message(body, 2, Some(20))?]);
        let mut control = Control::default();
        let mut session = ReaderSession::open(
            input()?,
            transcript,
            &ReallyMeCrypto,
            &ReallyMeCrypto,
            native,
            &mut control,
        )?;
        let first = session.request_response(&ReallyMeCrypto, b"reader-request-1", &mut control)?;
        for _ in 0..3 {
            assert_eq!(
                first
                    .device_response()?
                    .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?
                    .as_encoded(),
                NORMAL
            );
        }
        let second =
            session.request_response(&ReallyMeCrypto, b"reader-request-2", &mut control)?;
        assert_eq!(
            second
                .device_response()?
                .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?
                .document_count(),
            1
        );
        assert_eq!(
            first
                .device_response()?
                .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?
                .as_encoded(),
            NORMAL
        );
        assert_eq!(
            session.state(),
            ReaderSessionState::Closed(SessionCloseReason::PeerStatus(
                SessionStatusKind::SessionTermination
            ))
        );
        let observed = observed.borrow();
        assert_eq!(
            UnverifiedSessionEstablishment::parse::<4096>(
                &observed.sent[0],
                IsoEncodingProfile::Iso2021
            )?
            .encrypted_request(),
            support::READER1
        );
        assert_eq!(
            SessionData::parse::<4096>(&observed.sent[1], IsoEncodingProfile::Iso2021)?
                .encrypted_data(),
            Some(support::READER2)
        );
        assert_eq!(observed.sent.len(), 2);
        assert_eq!(observed.closed, [ChannelClose::Graceful]);
        Ok(())
    })
}

#[test]
fn transport_control_absence_and_document_processing_errors_are_distinct() -> Result<(), TestError>
{
    for control_code in [None, Some(10), Some(11), Some(20)] {
        with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
            let (native, observed) = Native::new([control_code.map_or_else(|| vec![0xa0], status)]);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            let reply = session.request_response(&ReallyMeCrypto, b"request", &mut control)?;
            assert!(reply.device_response()?.is_none());
            assert!(reply.session_reply().plaintext().is_none());
            if control_code.is_none() {
                assert_eq!(session.state(), ReaderSessionState::ReadyToRespond);
                session.finish(&mut control)?;
            }
            assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
            Ok(())
        })?;
    }
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let (native, observed) = Native::new([message(
            include_bytes!("../../../fuzz/seeds/device_response/general-error"),
            1,
            None,
        )?]);
        let mut control = Control::default();
        let mut session = ReaderSession::open(
            input()?,
            transcript,
            &ReallyMeCrypto,
            &ReallyMeCrypto,
            native,
            &mut control,
        )?;
        let reply = session.request_response(&ReallyMeCrypto, b"request", &mut control)?;
        assert_eq!(
            reply
                .device_response()?
                .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?
                .status(),
            ResponseStatus::GeneralError
        );
        assert_eq!(reply.session_reply().peer_status(), None);
        assert_eq!(session.state(), ReaderSessionState::ReadyToRespond);
        session.finish(&mut control)?;
        assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
        Ok(())
    })
}
