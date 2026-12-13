// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Execute the production C boundary with real aggregate authentication/policy.
#![cfg(feature = "native-batch")]
#![allow(
    unsafe_code,
    reason = "exercise actual C input/output ranges and one-shot worker tickets"
)]
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "../../mdoc-reader/tests/support/create_exchange.rs"]
mod exchange;
use certificate as trust;
#[path = "support/create_batch_policy.rs"]
mod create_profile;
#[path = "../../mdoc-mdl/tests/support/create_batch_issuers.rs"]
mod holder;
#[path = "support/create_batch_native.rs"]
mod native;
use buffa::{DecodeOptions, Message};
use exchange::{Entropy, Events, HolderAction, TestError};
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_crypto::Sign1Limits;
use mdoc_mdl::{NoDrivingConstraintRules, ProfileKind, ProfilePurpose};
use mdoc_proximity::{SessionControl, SessionInterruption};
use mdoc_reader::BatchVerificationProviders;
use mdoc_trust::SsiCertificateSignatures;
use reallyme_mdoc_reader_ffi::{
    NativeReaderError, NativeVerificationSession, reallyme_mdoc_reader_response_copy_v1,
    reallyme_mdoc_reader_response_length_v1, reallyme_mdoc_reader_response_release_v1,
    reallyme_mdoc_reader_verify_batch_v1, reallyme_mdoc_reader_verify_proximity_v1,
};
use rmdoc_proto_codec::v1::{
    BatchAcceptanceDisposition, BatchVerificationErrorReason, VerifyBatchRequest,
    VerifyBatchResponse, verify_batch_response::Outcome,
};
use std::{cell::RefCell, rc::Rc};
use zeroize::Zeroizing;
struct Control;
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        Ok(())
    }
}
fn command(profile: Profile) -> Result<VerifyBatchRequest, TestError> {
    let mut result = rmdoc_proto_codec::decode_batch_request_protobuf(include_bytes!(
        "../../../vectors/sdk_batch/request-aggregate-positive.binpb"
    ))?;
    result
        .selection
        .as_option_mut()
        .ok_or(TestError::Fixture)?
        .profile = if profile == Profile::Iso2021 {
        rmdoc_proto_codec::v1::RequestProfile::Iso2021
    } else {
        rmdoc_proto_codec::v1::RequestProfile::Edition2Draft
    }
    .into();
    Ok(result)
}

#[test]
fn actual_native_batch_scope_rejects_cross_operation_and_worker_and_releases_response()
-> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        exchange::with_plan(profile, |selection| {
            let events = Rc::new(RefCell::new(Events::default()));
            let factory = native::factory(
                selection,
                HolderAction::Batch {
                    count: 1,
                    positive: true,
                    bad_last: false,
                },
                Rc::clone(&events),
            )?;
            let kind = if profile == Profile::Iso2021 {
                ProfileKind::Iso2021
            } else {
                ProfileKind::Edition2Draft
            };
            let policy = create_profile::policy(kind, ProfilePurpose::Identification);
            let profiles = [&policy];
            let status = certificate::Status::new(None);
            let mut entropy = Entropy(3, 0);
            let mut control = Control;
            let providers = BatchVerificationProviders {
                issuers: &holder::Issuers,
                certificate_signatures: &SsiCertificateSignatures,
                certificate_status: &status,
                profiles: &profiles,
                profile_trust: &holder::Issuers,
                credential_status: &create_profile::Status::Good,
                driving_rules: &NoDrivingConstraintRules,
                calendar: None,
                issuer_suites: holder::SUITES,
                device_suites: holder::SUITES,
                device_limits: Sign1Limits::default(),
                recipients: &[],
                reader_authentication: None,
            };
            let input = Zeroizing::new(command(profile)?.encode_to_vec());
            let invalid = i64::from(NativeReaderError::InvalidHandle.code());
            let ticket = NativeVerificationSession {
                selection,
                factory,
                entropy: &mut entropy,
                control: &mut control,
            }
            .with_batch_invocation(
                providers,
                || Ok(certificate::NOW),
                |ticket| -> Result<i64, TestError> {
                    // SAFETY: The protected immutable request survives both synchronous calls.
                    assert_eq!(
                        unsafe {
                            reallyme_mdoc_reader_verify_proximity_v1(
                                ticket,
                                input.as_ptr(),
                                input.len(),
                            )
                        },
                        invalid
                    );
                    let other = std::thread::spawn(move || {
                        // SAFETY: A null empty range is valid; the worker ticket is foreign here.
                        unsafe {
                            reallyme_mdoc_reader_verify_batch_v1(ticket, core::ptr::null(), 0)
                        }
                    });
                    assert_eq!(other.join().map_err(|_| TestError::Fixture)?, invalid);
                    // SAFETY: The original input is initialized and immutable through the call.
                    let handle = unsafe {
                        reallyme_mdoc_reader_verify_batch_v1(ticket, input.as_ptr(), input.len())
                    };
                    assert!(handle > 0);
                    let length = reallyme_mdoc_reader_response_length_v1(handle);
                    let mut output = Zeroizing::new(vec![
                        0u8;
                        usize::try_from(length)
                            .map_err(|_| TestError::Fixture)?
                    ]);
                    // SAFETY: The exclusive output allocation has exactly the reported capacity.
                    assert_eq!(
                        unsafe {
                            reallyme_mdoc_reader_response_copy_v1(
                                handle,
                                output.as_mut_ptr(),
                                output.len(),
                            )
                        },
                        length
                    );
                    let parsed = DecodeOptions::new()
                        .reject_unknown_fields()
                        .decode_from_slice::<VerifyBatchResponse>(&output)?;
                    let Some(Outcome::Assessed(result)) = parsed.outcome.as_ref() else {
                        return Err(TestError::Fixture);
                    };
                    assert_eq!(
                        result
                            .acceptance
                            .as_option()
                            .map(|a| a.disposition.as_known()),
                        Some(Some(BatchAcceptanceDisposition::Accepted))
                    );
                    assert_eq!(result.associations[0].disclosures.len(), 1);
                    assert_eq!(reallyme_mdoc_reader_response_release_v1(handle), 0);
                    assert_eq!(reallyme_mdoc_reader_response_length_v1(handle), invalid);
                    // SAFETY: A consumed ticket must reject even the valid original request.
                    assert_eq!(
                        unsafe {
                            reallyme_mdoc_reader_verify_batch_v1(
                                ticket,
                                input.as_ptr(),
                                input.len(),
                            )
                        },
                        invalid
                    );
                    Ok(ticket)
                },
            )
            .map_err(|_| TestError::Fixture)??;
            // SAFETY: Expired tickets cannot invoke a borrowed operation after its scope.
            assert_eq!(
                unsafe {
                    reallyme_mdoc_reader_verify_batch_v1(ticket, input.as_ptr(), input.len())
                },
                invalid
            );
            assert_eq!(
                events.borrow().closes,
                [mdoc_proximity::ChannelClose::Graceful]
            );
            assert_eq!(events.borrow().drops, 1);
            Ok(())
        })?;
    }
    Ok(())
}

#[path = "support/create_batch_invocation.rs"]
mod invocation;
#[test]
fn every_native_outcome_matches_independent_schema_bytes() -> Result<(), TestError> {
    for mode in 0..=13 {
        let expected_failure = (7..=13)
            .contains(&mode)
            .then_some(BatchVerificationErrorReason::SessionFailed);
        assert_native_batch_case(mode, expected_failure)?;
    }
    Ok(())
}

#[test]
fn native_batch_rejects_a_signature_bound_to_another_session() -> Result<(), TestError> {
    assert_native_batch_case(
        invocation::OTHER_TRANSCRIPT,
        Some(BatchVerificationErrorReason::AuthenticationFailed),
    )
}

#[test]
fn native_batch_requires_available_nonrevoked_document_signer_status() -> Result<(), TestError> {
    for mode in [
        invocation::REVOKED_SIGNER,
        invocation::UNAVAILABLE_SIGNER_STATUS,
    ] {
        assert_native_batch_case(
            mode,
            Some(BatchVerificationErrorReason::AuthenticationFailed),
        )?;
    }
    Ok(())
}

fn assert_native_batch_case(
    mode: u32,
    expected_failure: Option<BatchVerificationErrorReason>,
) -> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        invocation::with_case(
            mode,
            profile,
            |ticket, input, expected| -> Result<(), TestError> {
                // SAFETY: The fixture retains the initialized immutable command on this worker.
                let handle = unsafe {
                    reallyme_mdoc_reader_verify_batch_v1(ticket, input.as_ptr(), input.len())
                };
                assert!(handle > 0);
                let length = reallyme_mdoc_reader_response_length_v1(handle);
                let mut output = Zeroizing::new(vec![
                    0u8;
                    usize::try_from(length)
                        .map_err(|_| TestError::Fixture)?
                ]);
                // SAFETY: The exclusive output allocation has the complete reported capacity.
                assert_eq!(
                    unsafe {
                        reallyme_mdoc_reader_response_copy_v1(
                            handle,
                            output.as_mut_ptr(),
                            output.len(),
                        )
                    },
                    length
                );
                assert_eq!(output.as_slice(), expected);
                if let Some(reason) = expected_failure {
                    let response = DecodeOptions::new()
                        .reject_unknown_fields()
                        .decode_from_slice::<VerifyBatchResponse>(&output)?;
                    // The failure arm cannot carry verified associations or disclosures.
                    assert_eq!(
                        response.outcome.as_ref(),
                        Some(&Outcome::Failure(reason.into()))
                    );
                }
                assert_eq!(reallyme_mdoc_reader_response_release_v1(handle), 0);
                // SAFETY: A failed exchange also consumes its worker ticket.
                assert_eq!(
                    unsafe {
                        reallyme_mdoc_reader_verify_batch_v1(ticket, input.as_ptr(), input.len())
                    },
                    i64::from(NativeReaderError::InvalidHandle.code())
                );
                Ok(())
            },
        )??;
    }
    Ok(())
}
