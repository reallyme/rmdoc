// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Aggregate SDK values are derived only from the actual delivered, accepted batch.
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "support/create_exchange.rs"]
mod exchange;
use certificate as trust;
#[path = "support/create_batch_command.rs"]
mod batch;
#[path = "../../mdoc-mdl/tests/support/create_profile.rs"]
mod create_profile;
#[path = "../../mdoc-mdl/tests/support/create_batch_issuers.rs"]
mod holder;
#[path = "../../mdoc-mdl/tests/support/mod.rs"]
mod support;
use buffa::{DecodeOptions, Message};
use exchange::{Entropy, Events, Factory, HolderAction, TestError};
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_crypto::{ReallyMeCrypto, Sign1Limits};
use mdoc_mdl::{NoDrivingConstraintRules, ProfileKind, ProfilePurpose};
use mdoc_proximity::{ChannelClose, SessionControl, SessionInterruption};
use mdoc_reader::{BatchVerificationProviders, FreshReaderOperation};
use mdoc_trust::{IssuerTrustErrorReason, SsiCertificateSignatures};
use rmdoc_proto_codec::v1::{
    BatchAcceptanceDisposition as Disposition, BatchAcceptancePolicy, BatchAgeRequirement,
    BatchMultiplicity, BatchResponseReuse, BatchSizePolicy, BatchSourceAssociation,
    BatchVerificationErrorReason as Failure, RequestErrorReason, VerifyBatchRequest,
    VerifyBatchResponse, batch_source_association::Source, verify_batch_response::Outcome,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use zeroize::Zeroizing;

fn command(profile: Profile, count: usize) -> VerifyBatchRequest {
    let mut command = VerifyBatchRequest::default()
        .with_selection(batch::command(profile, count))
        .with_acceptance(
            BatchAcceptancePolicy::default()
                .with_age_requirement(BatchAgeRequirement::Positive)
                .with_size_policy(BatchSizePolicy::ReportOnly),
        )
        .with_multiplicity(BatchMultiplicity::SingleDocument)
        .with_response_reuse(BatchResponseReuse::Forbid);
    for index in 0..count {
        command.associations.push(
            BatchSourceAssociation::default()
                .with_request_id(u64::try_from(index).unwrap_or(99))
                .with_source(Source::PlainDocumentIndex(
                    u32::try_from(index).unwrap_or(99),
                )),
        );
    }
    command
}
#[derive(Default)]
struct Control {
    stop: bool,
}
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        if self.stop {
            Err(SessionInterruption::Cancelled)
        } else {
            Ok(())
        }
    }
}
struct CountingTrust(Cell<u32>);
impl mdoc_mdl::MdlIssuerTrustProvider for CountingTrust {
    fn validate_issuer(
        &self,
        chain: &[Vec<u8>],
        signed: u64,
        now: u64,
        kind: ProfileKind,
    ) -> Result<mdoc_mdl::ApprovedMdlIssuer, mdoc_mdl::ProfileTrustErrorReason> {
        self.0.set(
            self.0
                .get()
                .checked_add(1)
                .ok_or(mdoc_mdl::ProfileTrustErrorReason::Contract)?,
        );
        mdoc_mdl::MdlIssuerTrustProvider::validate_issuer(
            &holder::Issuers,
            chain,
            signed,
            now,
            kind,
        )
    }
}
type RecordedRun = (VerifyBatchResponse, Rc<RefCell<Events>>, u32, bool);

fn run(
    profile: Profile,
    command: &[u8],
    action: HolderAction,
    revoked: bool,
    clock_fails: bool,
) -> Result<RecordedRun, TestError> {
    run_with_device_suites(
        profile,
        command,
        action,
        revoked,
        clock_fails,
        holder::SUITES,
    )
}

fn run_with_device_suites(
    profile: Profile,
    command: &[u8],
    action: HolderAction,
    revoked: bool,
    clock_fails: bool,
    device_suites: &[mdoc_crypto::Sign1Suite],
) -> Result<RecordedRun, TestError> {
    exchange::with_plan(profile, |selection| {
        let events = Rc::new(RefCell::new(Events::default()));
        let mut factory = Factory {
            context: selection.context(),
            action,
            events: Rc::clone(&events),
        };
        let kind = if profile == Profile::Iso2021 {
            ProfileKind::Iso2021
        } else {
            ProfileKind::Edition2Draft
        };
        let policy = create_profile::policy(kind, ProfilePurpose::Identification);
        let profiles = [&policy, &policy];
        let certificate_status = certificate::Status::new(None);
        let profile_trust = CountingTrust(Cell::new(0));
        let clock_count = Cell::new(0);
        let closed_at_clock = Cell::new(false);
        let mut entropy = Entropy(3, 0);
        let mut control = Control::default();
        let status = if revoked {
            create_profile::Status::Revoked
        } else {
            create_profile::Status::Good
        };
        let count = DecodeOptions::new()
            .decode_from_slice::<VerifyBatchRequest>(command)
            .ok()
            .and_then(|r| r.selection.as_option().map(|s| s.documents.len()))
            .unwrap_or(1);
        let providers = BatchVerificationProviders {
            issuers: &holder::Issuers,
            certificate_signatures: &SsiCertificateSignatures,
            certificate_status: &certificate_status,
            profiles: &profiles[..count.min(2)],
            profile_trust: &profile_trust,
            credential_status: &status,
            driving_rules: &NoDrivingConstraintRules,
            calendar: None,
            issuer_suites: holder::SUITES,
            device_suites,
            device_limits: Sign1Limits::default(),
            recipients: &[],
            reader_authentication: None,
        };
        let bytes = FreshReaderOperation {
            selection,
            factory: &mut factory,
            crypto: &ReallyMeCrypto,
            entropy: &mut entropy,
            control: &mut control,
        }
        .verify_batch_protobuf(command, providers, || {
            clock_count.set(clock_count.get() + 1);
            closed_at_clock.set(events.borrow().closes == [ChannelClose::Graceful]);
            if clock_fails {
                Err(IssuerTrustErrorReason::ClockUnavailable.into())
            } else {
                Ok(certificate::NOW)
            }
        })?;
        let response = DecodeOptions::new()
            .reject_unknown_fields()
            .decode_from_slice::<VerifyBatchResponse>(&bytes)?;
        if let Some(Outcome::Assessed(result)) = response.outcome.as_ref() {
            let expected = result
                .acceptance
                .as_option()
                .ok_or(TestError::Fixture)?
                .unique_document_count;
            assert_eq!(profile_trust.0.get(), expected);
        }
        Ok((response, events, clock_count.get(), closed_at_clock.get()))
    })
}
#[test]
fn fresh_aggregate_authenticates_every_instance_and_only_projects_selected_age_witnesses()
-> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        let command = command(profile, 2);
        let input = Zeroizing::new(command.encode_to_vec());
        let (response, events, clock_count, closed) = run(
            profile,
            &input,
            HolderAction::Batch {
                count: 2,
                positive: true,
                bad_last: false,
            },
            false,
            false,
        )?;
        let Some(Outcome::Assessed(result)) = response.outcome.as_ref() else {
            return Err(TestError::Fixture);
        };
        assert_eq!(
            result
                .acceptance
                .as_option()
                .map(|a| a.disposition.as_known()),
            Some(Some(Disposition::Accepted))
        );
        assert_eq!(result.associations.len(), 2);
        for row in &result.associations {
            assert_eq!(row.disclosures.len(), 1);
            assert_eq!(row.disclosures[0].identifier.as_str(), "age_over_21");
            assert_eq!(row.disclosures[0].value_cbor.as_slice(), b"\xf5");
        }
        assert_eq!(clock_count, 1);
        assert!(closed);
        assert_eq!(events.borrow().closes, [ChannelClose::Graceful]);
        let expected = rmdoc_proto_codec::encode_request(
            command.selection.as_option().ok_or(TestError::Fixture)?,
        )?;
        assert_eq!(
            &*events.borrow().sent_request,
            expected.device_request_cbor.as_slice()
        );
    }
    Ok(())
}
#[test]
fn negative_policy_result_never_releases_partial_disclosures_and_answered_is_explicit()
-> Result<(), TestError> {
    let mut command = command(Profile::Iso2021, 1);
    for positive_policy in [true, false] {
        if !positive_policy {
            command
                .acceptance
                .as_option_mut()
                .ok_or(TestError::Fixture)?
                .age_requirement = BatchAgeRequirement::Answered.into();
        }
        let (response, _, _, _) = run(
            Profile::Iso2021,
            &command.encode_to_vec(),
            HolderAction::Batch {
                count: 1,
                positive: false,
                bad_last: false,
            },
            false,
            false,
        )?;
        let Some(Outcome::Assessed(result)) = response.outcome.as_ref() else {
            return Err(TestError::Fixture);
        };
        let summary = result.acceptance.as_option().ok_or(TestError::Fixture)?;
        assert_eq!(
            summary.disposition.as_known(),
            Some(if positive_policy {
                Disposition::AgeNotEstablished
            } else {
                Disposition::Accepted
            })
        );
        assert_eq!(result.associations.len(), usize::from(!positive_policy));
        if !positive_policy {
            assert_eq!(
                result.associations[0].disclosures[0].identifier.as_str(),
                "age_over_16"
            );
        }
    }
    Ok(())
}
#[test]
fn late_device_or_administrative_status_and_clock_failures_are_atomic() -> Result<(), TestError> {
    for (bad_last, revoked, clock_fails, expected) in [
        (true, false, false, Failure::AuthenticationFailed),
        (false, true, false, Failure::ProfileRejected),
        (false, false, true, Failure::AuthenticationFailed),
    ] {
        let (response, events, _, _) = run(
            Profile::Iso2021,
            &command(Profile::Iso2021, 2).encode_to_vec(),
            HolderAction::Batch {
                count: 2,
                positive: true,
                bad_last,
            },
            revoked,
            clock_fails,
        )?;
        assert_eq!(response.outcome, Some(Outcome::Failure(expected.into())));
        assert_eq!(events.borrow().closes, [ChannelClose::Graceful]);
    }
    Ok(())
}
#[test]
fn missing_issuer_auth_is_a_document_failure_before_batch_policy() -> Result<(), TestError> {
    let (response, events, clock_count, _) = run(
        Profile::Iso2021,
        &command(Profile::Iso2021, 1).encode_to_vec(),
        HolderAction::MissingIssuerAuth { aggregate: true },
        false,
        false,
    )?;
    assert_eq!(
        response.outcome,
        Some(Outcome::Failure(Failure::InvalidDocument.into()))
    );
    let events = events.borrow();
    assert!(events.failures.is_empty());
    assert_eq!(events.receives, 1);
    assert_eq!(events.closes, [ChannelClose::Abort]);
    assert_eq!(clock_count, 0);
    Ok(())
}

#[test]
fn malformed_unknown_and_invalid_mapping_are_rejected_before_channel_activation()
-> Result<(), TestError> {
    for input in [
        vec![0xff],
        vec![0x40, 1],
        VerifyBatchRequest::default().encode_to_vec(),
        {
            let mut invalid = command(Profile::Iso2021, 1);
            invalid
                .associations
                .get_mut(0)
                .ok_or(TestError::Fixture)?
                .request_id = 99;
            invalid.encode_to_vec()
        },
        {
            let mut invalid = command(Profile::Iso2021, 1);
            invalid.multiplicity = 99i32.into();
            invalid.encode_to_vec()
        },
    ] {
        let (response, events, count, _) = run(
            Profile::Iso2021,
            &input,
            HolderAction::Batch {
                count: 1,
                positive: true,
                bad_last: false,
            },
            false,
            false,
        )?;
        assert!(matches!(response.outcome, Some(Outcome::InvalidRequest(_))));
        assert_eq!(events.borrow().preparations, 0);
        assert_eq!(count, 0);
    }
    let (response, _, _, _) = run(
        Profile::Iso2021,
        &[0x40, 1],
        HolderAction::Present,
        false,
        false,
    )?;
    assert_eq!(
        response.outcome,
        Some(Outcome::InvalidRequest(
            RequestErrorReason::UnknownProtobufField.into()
        ))
    );
    Ok(())
}
#[test]
fn empty_response_is_absence_instead_of_a_positive_age_or_acceptance() -> Result<(), TestError> {
    let (response, events, _, _) = run(
        Profile::Iso2021,
        &command(Profile::Iso2021, 1).encode_to_vec(),
        HolderAction::BatchNoDocument,
        false,
        false,
    )?;
    assert!(matches!(response.outcome, Some(Outcome::NoDocuments(_))));
    assert_eq!(events.borrow().closes, [ChannelClose::Graceful]);
    Ok(())
}

#[test]
fn explicit_reuse_multiplicity_and_source_accounting_preserve_actual_instances()
-> Result<(), TestError> {
    let profile = Profile::Edition2Draft;
    let mut reused = command(profile, 2);
    reused.response_reuse = BatchResponseReuse::Allow.into();
    reused
        .associations
        .get_mut(1)
        .ok_or(TestError::Fixture)?
        .source = Some(Source::PlainDocumentIndex(0));
    let (response, _, _, _) = run(
        profile,
        &reused.encode_to_vec(),
        HolderAction::Batch {
            count: 1,
            positive: true,
            bad_last: false,
        },
        false,
        false,
    )?;
    let Some(Outcome::Assessed(result)) = response.outcome.as_ref() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(
        result
            .acceptance
            .as_option()
            .map(|a| a.unique_document_count),
        Some(1)
    );
    assert_eq!(result.associations.len(), 2);
    reused.response_reuse = BatchResponseReuse::Forbid.into();
    let (response, events, _, _) = run(
        profile,
        &reused.encode_to_vec(),
        HolderAction::Batch {
            count: 1,
            positive: true,
            bad_last: false,
        },
        false,
        false,
    )?;
    assert!(matches!(response.outcome, Some(Outcome::InvalidRequest(_))));
    assert_eq!(events.borrow().preparations, 0);
    let mut multiple = command(profile, 1);
    multiple.multiplicity = BatchMultiplicity::MultipleDocuments.into();
    multiple.associations.push(
        BatchSourceAssociation::default()
            .with_request_id(0)
            .with_source(Source::PlainDocumentIndex(1)),
    );
    let (response, _, _, _) = run(
        profile,
        &multiple.encode_to_vec(),
        HolderAction::Batch {
            count: 2,
            positive: true,
            bad_last: false,
        },
        false,
        false,
    )?;
    let Some(Outcome::Assessed(result)) = response.outcome.as_ref() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(
        result
            .acceptance
            .as_option()
            .map(|a| a.documents[0].accepted_document_count),
        Some(2)
    );
    for (sources, expected) in [(1, Failure::MappingRejected), (2, Failure::MappingRejected)] {
        let mut missing = command(profile, 1);
        if sources == 1 {
            missing
                .associations
                .get_mut(0)
                .ok_or(TestError::Fixture)?
                .source = Some(Source::PlainDocumentIndex(1));
        }
        let (response, events, _, _) = run(
            profile,
            &missing.encode_to_vec(),
            HolderAction::Batch {
                count: sources,
                positive: true,
                bad_last: false,
            },
            false,
            false,
        )?;
        assert_eq!(response.outcome, Some(Outcome::Failure(expected.into())));
        assert_eq!(events.borrow().closes, [ChannelClose::Graceful]);
    }
    Ok(())
}
#[test]
fn selected_mandatory_route_keeps_optional_requests_unselected_and_preflights_missing_routes()
-> Result<(), TestError> {
    use rmdoc_proto_codec::v1::{
        BatchDocumentDisposition, BatchUseCaseRoute, DocumentSet, UseCase, UseCaseRequirement,
        UseCases,
    };
    let profile = Profile::Edition2Draft;
    let mut command = command(profile, 2);
    let mut cases = UseCases::default();
    for (index, requirement) in [
        (0, UseCaseRequirement::Mandatory),
        (1, UseCaseRequirement::Optional),
    ] {
        let mut set = DocumentSet::default();
        set.request_ids.push(index);
        let mut case = UseCase::default().with_requirement(requirement);
        case.document_sets.push(set);
        cases.cases.push(case);
    }
    command
        .selection
        .as_option_mut()
        .ok_or(TestError::Fixture)?
        .use_cases = cases.into();
    command.associations = command.associations.iter().take(1).cloned().collect();
    command.routes.push(
        BatchUseCaseRoute::default()
            .with_use_case_index(0)
            .with_document_set_index(0),
    );
    let (response, _, _, _) = run(
        profile,
        &command.encode_to_vec(),
        HolderAction::Batch {
            count: 1,
            positive: true,
            bad_last: false,
        },
        false,
        false,
    )?;
    let Some(Outcome::Assessed(result)) = response.outcome.as_ref() else {
        return Err(TestError::Fixture);
    };
    let acceptance = result.acceptance.as_option().ok_or(TestError::Fixture)?;
    assert_eq!(
        acceptance.disposition.as_known(),
        Some(Disposition::Accepted)
    );
    assert_eq!(
        acceptance.documents[1].disposition.as_known(),
        Some(BatchDocumentDisposition::NotSelected)
    );
    assert_eq!(result.associations.len(), 1);
    command.routes.clear();
    let (response, events, _, _) = run(
        profile,
        &command.encode_to_vec(),
        HolderAction::Batch {
            count: 1,
            positive: true,
            bad_last: false,
        },
        false,
        false,
    )?;
    assert!(matches!(response.outcome, Some(Outcome::InvalidRequest(_))));
    assert_eq!(events.borrow().preparations, 0);
    Ok(())
}

#[test]
fn automatic_mapping_is_opt_in_and_rejects_ambiguous_same_type_plain_sources()
-> Result<(), TestError> {
    use rmdoc_proto_codec::v1::BatchAssociationMode as Mode;
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        let mut auto = command(profile, 1);
        auto.associations.clear();
        auto.association_mode = Some(Mode::UniqueDocumentType.into());
        let (response, _, _, _) = run(
            profile,
            &auto.encode_to_vec(),
            HolderAction::Batch {
                count: 1,
                positive: true,
                bad_last: false,
            },
            false,
            false,
        )?;
        let Some(Outcome::Assessed(result)) = response.outcome.as_ref() else {
            return Err(TestError::Fixture);
        };
        assert_eq!(result.associations.len(), 1);
        assert_eq!(
            result.associations[0].disclosures[0].identifier.as_str(),
            "age_over_21"
        );
        let mut ambiguous = command(profile, 2);
        ambiguous.associations.clear();
        ambiguous.association_mode = Some(Mode::UniqueDocumentType.into());
        let (response, events, _, _) = run(
            profile,
            &ambiguous.encode_to_vec(),
            HolderAction::Batch {
                count: 2,
                positive: true,
                bad_last: false,
            },
            false,
            false,
        )?;
        assert_eq!(
            response.outcome,
            Some(Outcome::Failure(Failure::AmbiguousResponse.into()))
        );
        assert_eq!(events.borrow().closes, [ChannelClose::Graceful]);
        for invalid in [Some(Mode::Unspecified.into()), Some(99i32.into())] {
            auto.association_mode = invalid;
            let (response, events, _, _) = run(
                profile,
                &auto.encode_to_vec(),
                HolderAction::Batch {
                    count: 1,
                    positive: true,
                    bad_last: false,
                },
                false,
                false,
            )?;
            assert!(matches!(response.outcome, Some(Outcome::InvalidRequest(_))));
            assert_eq!(events.borrow().preparations, 0);
        }
    }
    Ok(())
}

#[test]
fn invalid_provider_or_recipient_setup_never_activates_a_fresh_channel() -> Result<(), TestError> {
    use mdoc_core::{DocumentRequestId, encode_encryption_parameters};
    use mdoc_crypto::DocumentResponseKey;
    use mdoc_reader::BatchRecipient;
    use rmdoc_proto_codec::v1::{DocumentInfo, ResponseEncryption};

    let profile = Profile::Edition2Draft;
    let recipient =
        DocumentResponseKey::generate(&mut Entropy(5, 0)).map_err(|_| TestError::Fixture)?;
    let foreign =
        DocumentResponseKey::generate(&mut Entropy(6, 0)).map_err(|_| TestError::Fixture)?;
    let parameters = encode_encryption_parameters(recipient.public_key_cbor(), Some(b"request"))
        .map_err(|_| TestError::Fixture)?;
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Fault {
        Profiles,
        IssuerSuites,
        ExcessRecipients,
        ForeignRequest,
        DuplicateRecipients,
        WrongKey,
        MissingRecipient,
        UnadvertisedRecipient,
    }
    for fault in [
        Fault::Profiles,
        Fault::IssuerSuites,
        Fault::ExcessRecipients,
        Fault::ForeignRequest,
        Fault::DuplicateRecipients,
        Fault::WrongKey,
        Fault::MissingRecipient,
        Fault::UnadvertisedRecipient,
    ] {
        exchange::with_plan(profile, |selection| {
            let count = if fault == Fault::DuplicateRecipients {
                2
            } else {
                1
            };
            let mut command = command(profile, count);
            if fault != Fault::UnadvertisedRecipient {
                command
                    .selection
                    .as_option_mut()
                    .ok_or(TestError::Fixture)?
                    .documents
                    .get_mut(0)
                    .ok_or(TestError::Fixture)?
                    .information = DocumentInfo::default()
                    .with_response_encryption(
                        ResponseEncryption::default()
                            .with_tagged_encryption_parameters_cbor(parameters.as_bytes().to_vec()),
                    )
                    .into();
            }
            let events = Rc::new(RefCell::new(Events::default()));
            let mut factory = Factory {
                context: selection.context(),
                action: HolderAction::BatchNoDocument,
                events: Rc::clone(&events),
            };
            let policy =
                create_profile::policy(ProfileKind::Edition2Draft, ProfilePurpose::Identification);
            let policies = [&policy, &policy];
            let status = certificate::Status::new(None);
            let mut recipients = vec![BatchRecipient {
                request_id: DocumentRequestId::new(if fault == Fault::ForeignRequest {
                    1
                } else {
                    0
                }),
                key: if fault == Fault::WrongKey {
                    &foreign
                } else {
                    &recipient
                },
            }];
            if matches!(fault, Fault::DuplicateRecipients | Fault::ExcessRecipients) {
                recipients.push(BatchRecipient {
                    request_id: DocumentRequestId::new(0),
                    key: &recipient,
                });
            }
            if fault == Fault::MissingRecipient {
                recipients.clear();
            }
            let providers = BatchVerificationProviders {
                issuers: &holder::Issuers,
                certificate_signatures: &SsiCertificateSignatures,
                certificate_status: &status,
                profiles: if fault == Fault::Profiles {
                    &[]
                } else {
                    &policies[..count]
                },
                profile_trust: &holder::Issuers,
                credential_status: &create_profile::Status::Good,
                driving_rules: &NoDrivingConstraintRules,
                calendar: None,
                issuer_suites: if fault == Fault::IssuerSuites {
                    &[]
                } else {
                    holder::SUITES
                },
                device_suites: holder::SUITES,
                device_limits: Sign1Limits::default(),
                recipients: &recipients,
                reader_authentication: None,
            };
            let mut entropy = Entropy(3, 0);
            let mut control = Control::default();
            let result = FreshReaderOperation {
                selection,
                factory: &mut factory,
                crypto: &ReallyMeCrypto,
                entropy: &mut entropy,
                control: &mut control,
            }
            .verify_batch(&command, providers, || {
                Err(IssuerTrustErrorReason::ClockUnavailable.into())
            });
            assert!(matches!(result.outcome, Some(Outcome::InvalidRequest(_))));
            assert_eq!(events.borrow().preparations, 0);
            assert_eq!(entropy.1, 0);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn empty_device_signature_allowlist_rejects_signed_documents_after_delivery()
-> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        let command = command(profile, 1);
        let bytes = Zeroizing::new(command.encode_to_vec());
        let (result, events, _, closed) = run_with_device_suites(
            profile,
            &bytes,
            HolderAction::Batch {
                count: 1,
                positive: true,
                bad_last: false,
            },
            false,
            false,
            &[],
        )?;
        assert_eq!(
            result.outcome,
            Some(Outcome::Failure(Failure::AuthenticationFailed.into()))
        );
        assert!(closed);
        assert_eq!(events.borrow().preparations, 1);
    }
    Ok(())
}
