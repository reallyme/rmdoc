// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sealed batch acceptance must retain the actual delivered source owners.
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
use mdoc_core::{IsoEncodingProfile as Profile, UnverifiedDeviceResponse};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_proximity::{ChannelClose, ReaderSession, SessionErrorReason, SessionInterruption};
use mdoc_reader::{
    DeliveredMdlBatch, ExchangeError, ReaderRequest, bind_delivered_mdl_batch,
    complete_reader_request,
};
use session_support::{Control, Native};
use support::TestError;
static_assertions::assert_not_impl_any!(DeliveredMdlBatch<'static>:Clone,Copy);
static_assertions::assert_impl_all!(DeliveredMdlBatch<'static>:zeroize::ZeroizeOnDrop);

#[test]
fn actual_signed_batch_binds_delivery_and_final_interruption_blocks_acceptance()
-> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        holder::with_session(profile, |transcript| {
            exchange::with_request(profile, |request| {
                let wire = exchange::signed(transcript, 1)?;
                let (native, observed) =
                    Native::new([exchange::message(transcript, wire.as_bytes(), None)?]);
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
                completed.with_response(&mut control,|delivery,control|{
   let document=delivery.response().document_at(0)?.ok_or(TestError::Missing)?;
   exchange::with_assessment(delivery.request(),delivery.response(),delivery.transcript(),&[],&[document],|assessment|{
    let accepted=assessment.accepted().ok_or(TestError::Missing)?;
    let result=bind_delivered_mdl_batch(&delivery,accepted,control).map_err(|_|TestError::Missing)?;
    assert_eq!(observed.borrow().closed,[ChannelClose::Graceful]);assert!(core::ptr::eq(result.delivery(),&delivery));
    assert_eq!(format!("{result:?}"),"DeliveredMdlBatch(REDACTED)");
    let encoded=rmdoc_proto_codec::encode_batch_acceptance_protobuf(result.acceptance().assessment().outcome()).map_err(|_|TestError::Missing)?;assert!(!encoded.is_empty());
    let mut cancelled=Control{checks:0,fail_at:Some(1),reason:Some(SessionInterruption::Cancelled)};
    assert!(matches!(bind_delivered_mdl_batch(&delivery,assessment.accepted().ok_or(TestError::Missing)?,&mut cancelled),Err(ExchangeError::Session(e)) if e.reason()==SessionErrorReason::Interrupted(SessionInterruption::Cancelled)));
    Ok(())
   })
  }).map_err(|_|TestError::Missing)??;
                Ok(())
            })
        })?;
    }
    Ok(())
}
#[test]
fn reparsed_response_equal_request_and_equal_transcript_are_foreign_owners() -> Result<(), TestError>
{
    holder::with_session(Profile::Iso2021, |transcript| {
        exchange::with_request(Profile::Iso2021, |request| {
            let wire = exchange::signed(transcript, 1)?;
            let (native, _) = Native::new([exchange::message(transcript, wire.as_bytes(), None)?]);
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
            completed
                .with_response(&mut control, |delivery, control| {
                    let reparsed = UnverifiedDeviceResponse::parse::<65536>(
                        delivery.response().as_encoded(),
                        Profile::Iso2021,
                    )?;
                    let doc = reparsed.document_at(0)?.ok_or(TestError::Missing)?;
                    exchange::with_assessment(
                        request,
                        &reparsed,
                        transcript,
                        &[],
                        &[doc],
                        |assessment| {
                            assert!(matches!(
                                bind_delivered_mdl_batch(
                                    &delivery,
                                    assessment.accepted().ok_or(TestError::Missing)?,
                                    control
                                ),
                                Err(ExchangeError::DeliveryContextMismatch)
                            ));
                            Ok(())
                        },
                    )?;
                    exchange::with_request(Profile::Iso2021, |other_request| {
                        assert_eq!(other_request.as_encoded(), delivery.request().as_encoded());
                        let doc = delivery
                            .response()
                            .document_at(0)?
                            .ok_or(TestError::Missing)?;
                        exchange::with_assessment(
                            other_request,
                            delivery.response(),
                            transcript,
                            &[],
                            &[doc],
                            |assessment| {
                                assert!(matches!(
                                    bind_delivered_mdl_batch(
                                        &delivery,
                                        assessment.accepted().ok_or(TestError::Missing)?,
                                        control
                                    ),
                                    Err(ExchangeError::DeliveryContextMismatch)
                                ));
                                Ok(())
                            },
                        )
                    })?;
                    holder::with_session(Profile::Iso2021, |other_transcript| {
                        assert_eq!(other_transcript.as_encoded(), transcript.as_encoded());
                        let doc = delivery
                            .response()
                            .document_at(0)?
                            .ok_or(TestError::Missing)?;
                        exchange::with_assessment(
                            request,
                            delivery.response(),
                            other_transcript,
                            &[],
                            &[doc],
                            |assessment| {
                                assert!(matches!(
                                    bind_delivered_mdl_batch(
                                        &delivery,
                                        assessment.accepted().ok_or(TestError::Missing)?,
                                        control
                                    ),
                                    Err(ExchangeError::DeliveryContextMismatch)
                                ));
                                Ok(())
                            },
                        )
                    })
                })
                .map_err(|_| TestError::Missing)??;
            Ok(())
        })
    })
}

struct Fixed;
impl mdoc_crypto::EntropySource for Fixed {
    fn fill_candidate(&mut self, target: &mut [u8; 32]) -> Result<(), mdoc_crypto::CryptoError> {
        target.fill(5);
        Ok(())
    }
}
#[test]
fn actual_hpke_and_plain_batch_share_the_delivered_outer_response() -> Result<(), TestError> {
    holder::with_session(Profile::Edition2Draft, |transcript| {
        let recipient = mdoc_crypto::DocumentResponseKey::generate(&mut Fixed)
            .map_err(|_| TestError::Missing)?;
        let params =
            mdoc_core::encode_encryption_parameters(recipient.public_key_cbor(), Some(b"request"))?;
        let info = rmdoc_proto_codec::v1::DocumentInfo::default().with_response_encryption(
            rmdoc_proto_codec::v1::ResponseEncryption::default()
                .with_tagged_encryption_parameters_cbor(params.as_bytes().to_vec()),
        );
        let mut command = exchange::command(Profile::Edition2Draft, 2);
        command
            .documents
            .get_mut(0)
            .ok_or(TestError::Missing)?
            .information = Some(info).into();
        rmdoc_proto_codec::with_encoded_request(&command, |request| {
            let body = include_bytes!("../../../vectors/batch/mixed-age-response.cbor");
            let (native, observed) = Native::new([exchange::message(transcript, body, Some(20))?]);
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
            completed
                .with_response(&mut control, |delivery, control| {
                    let binding = mdoc_core::BoundEncryptedDocuments::bind::<65536>(
                        delivery.request(),
                        delivery.response(),
                        delivery.transcript(),
                        0,
                    )?;
                    let opened = recipient.open(&binding).map_err(|_| TestError::Missing)?;
                    let encrypted = opened.document_at(0)?.ok_or(TestError::Missing)?;
                    let plain = delivery
                        .response()
                        .document_at(0)?
                        .ok_or(TestError::Missing)?;
                    exchange::with_assessment(
                        delivery.request(),
                        delivery.response(),
                        delivery.transcript(),
                        &[&opened],
                        &[encrypted, plain],
                        |assessment| {
                            let bound = bind_delivered_mdl_batch(
                                &delivery,
                                assessment.accepted().ok_or(TestError::Missing)?,
                                control,
                            )
                            .map_err(|_| TestError::Missing)?;
                            assert_eq!(
                                bound
                                    .acceptance()
                                    .assessment()
                                    .outcome()
                                    .unique_document_count,
                                2
                            );
                            assert_eq!(observed.borrow().closed, [ChannelClose::Graceful]);
                            Ok(())
                        },
                    )
                })
                .map_err(|_| TestError::Missing)?
        })
        .map_err(|_| TestError::Missing)?
    })
}
#[test]
fn bad_device_proof_cannot_reach_delivered_acceptance() -> Result<(), TestError> {
    holder::with_session(Profile::Iso2021, |transcript| {
        exchange::with_request(Profile::Iso2021, |request| {
            let body = exchange::signed(transcript, 2)?;
            let (native, _) = Native::new([exchange::message(transcript, body.as_bytes(), None)?]);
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
            completed
                .with_response(&mut control, |delivery, _| {
                    let doc = delivery
                        .response()
                        .document_at(0)?
                        .ok_or(TestError::Missing)?;
                    let mut called = false;
                    let result = exchange::with_assessment(
                        delivery.request(),
                        delivery.response(),
                        delivery.transcript(),
                        &[],
                        &[doc],
                        |_| {
                            called = true;
                            Ok(())
                        },
                    );
                    assert!(matches!(result, Err(TestError::Verification(_))));
                    assert!(!called);
                    Ok::<(), TestError>(())
                })
                .map_err(|_| TestError::Missing)??;
            Ok(())
        })
    })
}
