// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Schema-owned native operation cases shared by compiled language fixtures.
use crate::{certificate, create_profile, exchange, holder, native};
use buffa::Message;
use exchange::{Entropy, Events, HolderAction, TestError};
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_crypto::Sign1Limits;
use mdoc_mdl::{NoDrivingConstraintRules, ProfileKind, ProfilePurpose};
use mdoc_proximity::{SessionControl, SessionInterruption};
use mdoc_reader::BatchVerificationProviders;
use mdoc_trust::{IssuerTrustErrorReason, SsiCertificateSignatures};
use reallyme_mdoc_reader_ffi::NativeVerificationSession;
use rmdoc_proto_codec::{
    decode_batch_request_protobuf,
    v1::{BatchVerificationErrorReason, VerifyBatchResponse, verify_batch_response::Outcome},
};
use ssi_revocation::StatusCheckError;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use zeroize::Zeroizing;

pub const OTHER_TRANSCRIPT: u32 = 14;
pub const REVOKED_SIGNER: u32 = 15;
pub const UNAVAILABLE_SIGNER_STATUS: u32 = 16;

struct Control {
    mode: u32,
    events: Rc<RefCell<Events>>,
}
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        let events = self
            .events
            .try_borrow()
            .map_err(|_| SessionInterruption::ClockUnavailable)?;
        match self.mode {
            7 => Err(SessionInterruption::Cancelled),
            8 if events.receives > 0 => Err(SessionInterruption::Cancelled),
            9 if events.receives > 0 => Err(SessionInterruption::Deadline),
            _ => Ok(()),
        }
    }
}
pub fn with_case<R>(
    mode: u32,
    profile: Profile,
    invoke: impl FnOnce(i64, &[u8], &[u8]) -> R,
) -> Result<R, TestError> {
    if mode > UNAVAILABLE_SIGNER_STATUS {
        return Err(TestError::Fixture);
    }
    exchange::with_plan(profile, |selection| {
        let events = Rc::new(RefCell::new(Events::default()));
        let action = match mode {
            2 => HolderAction::BatchNoDocument,
            OTHER_TRANSCRIPT => HolderAction::BatchSignOtherTranscript,
            _ => HolderAction::Batch {
                count: 1,
                positive: mode != 1,
                bad_last: false,
            },
        };
        let destructions = Rc::new(Cell::new(0));
        let fault = match mode {
            10 => native::Fault::ReceiveDisconnected,
            11 => native::Fault::SendUncertain,
            12 => native::Fault::CloseFailure,
            13 => native::Fault::ReceiveUnavailable,
            _ => native::Fault::None,
        };
        let factory = native::factory_with_fault(
            selection,
            action,
            Rc::clone(&events),
            fault,
            Rc::clone(&destructions),
        )?;
        let kind = if profile == Profile::Iso2021 {
            ProfileKind::Iso2021
        } else {
            ProfileKind::Edition2Draft
        };
        let policy = create_profile::policy(kind, ProfilePurpose::Identification);
        let profiles = [&policy];
        let status = certificate::Status::new(match mode {
            REVOKED_SIGNER => Some(StatusCheckError::Revoked),
            UNAVAILABLE_SIGNER_STATUS => Some(StatusCheckError::Unavailable),
            _ => None,
        });
        let mut entropy = Entropy(3, 0);
        let mut control = Control {
            mode,
            events: Rc::clone(&events),
        };
        let clock_calls = Cell::new(0u32);
        let credential_status = if mode == 5 {
            create_profile::Status::Revoked
        } else {
            create_profile::Status::Good
        };
        let providers = BatchVerificationProviders {
            issuers: &holder::Issuers,
            certificate_signatures: &SsiCertificateSignatures,
            certificate_status: &status,
            profiles: &profiles,
            profile_trust: &holder::Issuers,
            credential_status: &credential_status,
            driving_rules: &NoDrivingConstraintRules,
            calendar: None,
            issuer_suites: holder::SUITES,
            device_suites: holder::SUITES,
            device_limits: Sign1Limits::default(),
            recipients: &[],
            reader_authentication: None,
        };
        let mut command = decode_batch_request_protobuf(include_bytes!(
            "../../../../vectors/sdk_batch/request-aggregate-positive.binpb"
        ))?;
        command
            .selection
            .as_option_mut()
            .ok_or(TestError::Fixture)?
            .profile = if profile == Profile::Iso2021 {
            rmdoc_proto_codec::v1::RequestProfile::Iso2021
        } else {
            rmdoc_proto_codec::v1::RequestProfile::Edition2Draft
        }
        .into();
        if mode == 6 {
            command.associations.clear();
            command.association_mode =
                Some(rmdoc_proto_codec::v1::BatchAssociationMode::UniqueDocumentType.into());
        }
        let input = Zeroizing::new(if mode == 3 {
            vec![0xff]
        } else {
            command.encode_to_vec()
        });
        let interrupted = Zeroizing::new(
            VerifyBatchResponse {
                outcome: Some(Outcome::Failure(
                    BatchVerificationErrorReason::SessionFailed.into(),
                )),
            }
            .encode_to_vec(),
        );
        let authentication_failed = Zeroizing::new(
            VerifyBatchResponse {
                outcome: Some(Outcome::Failure(
                    BatchVerificationErrorReason::AuthenticationFailed.into(),
                )),
            }
            .encode_to_vec(),
        );
        let expected: &[u8] = match mode {
            0 | 6 => {
                include_bytes!("../../../../vectors/sdk_batch/response-aggregate-positive.binpb")
            }
            1 => include_bytes!("../../../../vectors/sdk_batch/response-aggregate-negative.binpb"),
            2 => b"\x10\x01",
            3 => b"\x20\x01",
            4 | OTHER_TRANSCRIPT | REVOKED_SIGNER | UNAVAILABLE_SIGNER_STATUS => {
                &authentication_failed
            }
            5 => b"\x18\x06",
            7..=13 => &interrupted,
            _ => return Err(TestError::Fixture),
        };
        let outcome = NativeVerificationSession {
            selection,
            factory,
            entropy: &mut entropy,
            control: &mut control,
        }
        .with_batch_invocation(
            providers,
            || {
                clock_calls.set(
                    clock_calls
                        .get()
                        .checked_add(1)
                        .ok_or(IssuerTrustErrorReason::ClockUnavailable)?,
                );
                if events.borrow().closes != [mdoc_proximity::ChannelClose::Graceful] {
                    return Err(IssuerTrustErrorReason::ClockUnavailable.into());
                }
                if mode == 4 {
                    Err(IssuerTrustErrorReason::ClockUnavailable.into())
                } else {
                    Ok(certificate::NOW)
                }
            },
            |ticket| invoke(ticket, &input, expected),
        )
        .map_err(|_| TestError::Fixture)?;
        let recorded = events.borrow();
        if destructions.get() != 1 {
            return Err(TestError::Fixture);
        }
        if mode == 3 || mode == 7 {
            if recorded.preparations != 0
                || !recorded.closes.is_empty()
                || recorded.drops != 0
                || entropy.1 != 0
                || clock_calls.get() != 0
            {
                return Err(TestError::Fixture);
            }
        } else if (8..=13).contains(&mode) {
            // Failed teardown follows the request and its termination message;
            // every earlier interruption permits only the original request.
            let sends = if mode == 12 { 2 } else { 1 };
            let close = if mode == 12 {
                mdoc_proximity::ChannelClose::Graceful
            } else {
                mdoc_proximity::ChannelClose::Abort
            };
            assert_eq!(
                (
                    recorded.preparations,
                    recorded.opens,
                    recorded.sends,
                    recorded.receives,
                    recorded.closes.as_slice(),
                    recorded.drops,
                    entropy.1,
                    clock_calls.get()
                ),
                (1, 1, sends, u32::from(mode != 11), &[close][..], 1, 1, 0),
                "native lifecycle scenario {mode}"
            );
        } else if recorded.closes != [mdoc_proximity::ChannelClose::Graceful] || recorded.drops != 1
        {
            return Err(TestError::Fixture);
        }
        if (OTHER_TRANSCRIPT..=UNAVAILABLE_SIGNER_STATUS).contains(&mode) {
            // The candidate has passed the native delivery path and reached the
            // configured issuer status checker. Rejection is from verification.
            assert!(recorded.failures.is_empty());
            assert_eq!(recorded.receives, 1);
            assert_eq!(clock_calls.get(), 1);
            assert_eq!(status.calls.get(), 1);
            assert_eq!(status.seen_time.get(), certificate::NOW);
        }
        Ok(outcome)
    })
}
