// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Failed response interpretation cannot escape even with terminal peer status.
mod response_support;
mod session_support;
mod support;
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, ResponseField, ResponseWireErrorReason, VersionErrorReason,
    WireErrorReason,
};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_proximity::{
    ChannelClose, ProximityErrorReason, ProximityTransportError, ReaderSession, ReaderSessionState,
    SessionCloseReason, SessionErrorReason,
};
use response_support::message;
use session_support::{Control, Native, status};
use support::{TestError, input, with_transcript};

#[test]
fn model_failures_precede_terminal_closure_and_report_only_generic_cbor_failures()
-> Result<(), TestError> {
    let cases: &[(&[u8], ErrorReason, bool)] = &[
        (&[], ErrorReason::Wire(WireErrorReason::MalformedCbor), true),
        (
            &[0xff],
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
            true,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/both-auth"),
            ErrorReason::ResponseWire(ResponseWireErrorReason::InvalidDeviceAuthChoice),
            false,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/missing-device"),
            ErrorReason::ResponseWire(ResponseWireErrorReason::MissingField(
                ResponseField::DeviceSigned,
            )),
            false,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/returned-error-conflict"),
            ErrorReason::ResponseWire(ResponseWireErrorReason::ReturnedElementReportedError),
            false,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/draft-zk"),
            ErrorReason::ResponseWire(ResponseWireErrorReason::UnsupportedZkDocuments),
            false,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/draft-encrypted"),
            ErrorReason::ResponseWire(ResponseWireErrorReason::UnsupportedEncryptedDocuments),
            false,
        ),
        (
            include_bytes!("../../../fuzz/seeds/device_response/unsupported-major"),
            ErrorReason::ResponseWire(ResponseWireErrorReason::EngagementMajorExceeded),
            false,
        ),
        (
            b"\xa2\x67version\x630.1\x66status\x00",
            ErrorReason::Version(VersionErrorReason::UnsupportedMajor),
            false,
        ),
    ];
    for (body, expected, report) in cases {
        for terminal in [false, true] {
            with_transcript(IsoEncodingProfile::Edition2Draft, |transcript| {
                let (native, observed) = Native::new([message(body, 1, terminal.then_some(20))?]);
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
                    .request_response(&ReallyMeCrypto, b"request", &mut control)
                    .err()
                    .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
                assert_eq!(
                    error.reason(),
                    SessionErrorReason::Response((*expected).into())
                );
                assert_eq!(
                    session.state(),
                    ReaderSessionState::Closed(SessionCloseReason::Failure)
                );
                let observed = observed.borrow();
                assert_eq!(observed.closed, [ChannelClose::Abort]);
                assert_eq!(observed.dropped, 1);
                assert_eq!(observed.sent.len(), if *report { 2 } else { 1 });
                if *report {
                    assert_eq!(observed.sent[1], status(11));
                }
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn response_resource_limits_are_not_mislabeled_as_malformed_cbor() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Edition2Draft, |transcript| {
        let mut body = vec![0x81; 65];
        body.push(0);
        let (native, observed) = Native::new([message(&body, 1, Some(20))?]);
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
            .request_response(&ReallyMeCrypto, b"request", &mut control)
            .err()
            .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
        assert_eq!(
            error.reason(),
            SessionErrorReason::Response(ErrorReason::Wire(WireErrorReason::ResourceLimit).into())
        );
        assert_eq!(observed.borrow().sent.len(), 1);
        assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
        Ok(())
    })
}

#[test]
fn failed_best_effort_decoding_report_preserves_primary_and_cleanup_reasons()
-> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let (mut native, observed) = Native::new([message(&[0xff], 1, Some(20))?]);
        native.send_error_at = Some(2);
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
        let error = session
            .request_response(&ReallyMeCrypto, b"request", &mut control)
            .err()
            .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
        assert_eq!(
            error.reason(),
            SessionErrorReason::Response(ErrorReason::Wire(WireErrorReason::MalformedCbor).into())
        );
        assert_eq!(
            error.cleanup_error(),
            Some(ProximityTransportError::CloseFailed)
        );
        assert_eq!(observed.borrow().sent.len(), 2);
        assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
        Ok(())
    })
}

#[test]
fn exact_namespace_tag_uses_actual_engagement_profile() -> Result<(), TestError> {
    let body = include_bytes!("../../../fuzz/seeds/device_response/wide-namespace-tag");
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        with_transcript(profile, |transcript| {
            let (native, observed) = Native::new([message(body, 1, Some(20))?]);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            let result = session.request_response(&ReallyMeCrypto, b"request", &mut control);
            if profile == IsoEncodingProfile::Iso2021 {
                let reply = result?;
                let response = reply
                    .device_response()?
                    .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
                assert_eq!(response.as_encoded(), body);
                assert_eq!(
                    response
                        .document_at(0)?
                        .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?
                        .device_signed()
                        .namespaces()
                        .as_encoded(),
                    b"\xd9\x00\x18\x41\xa0"
                );
                assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
            } else {
                let error = result
                    .err()
                    .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
                assert_eq!(
                    error.reason(),
                    SessionErrorReason::Response(
                        ErrorReason::Wire(WireErrorReason::EncodingRule).into()
                    )
                );
                assert_eq!(observed.borrow().sent[1], status(11));
                assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn aead_failure_precedes_response_schema_and_terminal_status() -> Result<(), TestError> {
    for body in [response_support::NORMAL, &[0xff]] {
        for empty in [false, true] {
            with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
                let mut bytes = response_support::ciphertext(body, 1)?.into_zeroizing();
                *bytes
                    .last_mut()
                    .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)? ^= 1;
                let wire = session_support::data(if empty { &[] } else { &bytes }, Some(20));
                let (native, observed) = Native::new([wire]);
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
                    .request_response(&ReallyMeCrypto, b"request", &mut control)
                    .err()
                    .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
                let expected = if empty {
                    ProximityErrorReason::TruncatedCiphertext
                } else {
                    ProximityErrorReason::Crypto(
                        mdoc_crypto::CryptoErrorReason::AuthenticationFailed.into(),
                    )
                };
                assert_eq!(error.reason(), SessionErrorReason::Cipher(expected.into()));
                assert_eq!(observed.borrow().sent[1], status(10));
                assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
                assert_eq!(
                    session.state(),
                    ReaderSessionState::Closed(SessionCloseReason::Failure)
                );
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn typed_draft_exchange_retains_groups_and_rejects_unsolicited_groups() -> Result<(), TestError> {
    use codec_cbor::general::{Limits, MapEntry, Profile, ValueRef, encode};
    use mdoc_core::{
        BoundEncryptedDocuments, DeviceRequestPlan, DisclosureRequest,
        DocumentEncryptionErrorReason, DocumentRequestId, DocumentRequestInfo,
        DocumentRequestOptions, DocumentType, ElementIdentifier, EncryptionParametersBytes,
        Namespace, RequestInformation, RequestPlanProfile, RequestedElement, RequestedNamespace,
        RetentionIntent, encode_device_request_with_info, encode_encryption_parameters,
    };
    const MAX: usize = 8192;
    with_transcript(IsoEncodingProfile::Edition2Draft, |transcript| {
        let encoded =
            encode_encryption_parameters(transcript.reader_key().unverified_key_cbor(), None)?;
        let parameters = EncryptionParametersBytes::parse::<MAX>(encoded.as_bytes())?;
        let doc_type = DocumentType::new("doc")?;
        let ns = Namespace::new("n")?;
        let el = ElementIdentifier::new("a")?;
        let elements = [RequestedElement::new(&el, RetentionIntent::TransactionOnly)];
        let groups = [RequestedNamespace::new(&ns, &elements)?];
        let requests = [DisclosureRequest::new(&doc_type, &groups)?];
        let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, &requests, None)?;
        let doc_info = [DocumentRequestInfo::with_response_encryption(
            &plan,
            DocumentRequestId::new(0),
            DocumentRequestOptions::default(),
            &parameters,
        )?];
        let info = RequestInformation::new(&plan, &doc_info, None)?;
        let request = encode_device_request_with_info::<MAX>(&info)?;

        // Transport checks wire framing. The HPKE tests separately verify points and ciphertext.
        let mut enc = [0u8; 65];
        enc[0] = 4;
        for id in [0, 1] {
            let group = [
                MapEntry::new(ValueRef::Text("enc"), ValueRef::Bytes(&enc)),
                MapEntry::new(ValueRef::Text("cipherText"), ValueRef::Bytes(&[0; 16])),
                MapEntry::new(ValueRef::Text("docRequestID"), ValueRef::Unsigned(id)),
            ];
            let groups = [ValueRef::Map(&group)];
            let fields = [
                MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
                MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
                MapEntry::new(
                    ValueRef::Text("encryptedDocuments"),
                    ValueRef::Array(&groups),
                ),
            ];
            let wire = encode(
                &ValueRef::Map(&fields),
                Profile::preferred(),
                Limits::default(),
            )?;
            let (native, observed) = Native::new([message(wire.as_bytes(), 1, Some(20))?]);
            let mut control = Control::default();
            let mut session = ReaderSession::open(
                input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )?;
            let returned =
                session.request_response_with_encryption(&ReallyMeCrypto, &request, &mut control);
            if id == 0 {
                let reply = returned?;
                assert!(core::ptr::eq(reply.request(), &request));
                assert!(core::ptr::eq(reply.transcript(), transcript));
                let response = reply
                    .device_response()?
                    .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?;
                let binding = BoundEncryptedDocuments::bind::<MAX>(
                    reply.request(),
                    &response,
                    reply.transcript(),
                    0,
                )?;
                assert_eq!(binding.group().request_id(), DocumentRequestId::new(0));
                assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
            } else {
                assert_eq!(
                    returned.err().map(mdoc_proximity::SessionError::reason),
                    Some(SessionErrorReason::Response(
                        DocumentEncryptionErrorReason::UnrequestedGroup.into()
                    )),
                );
                assert_eq!(observed.borrow().closed, [ChannelClose::Abort]);
            }
        }
        Ok(())
    })
}
