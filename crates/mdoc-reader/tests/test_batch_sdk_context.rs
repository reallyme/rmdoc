// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Aggregate SDK retains actual opened sources, signer scope and final control.
#[path = "support/create_batch_exchange.rs"]
mod batch;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "../../mdoc-mdl/tests/support/create_profile.rs"]
mod create_profile;
#[path = "../../mdoc-mdl/tests/support/create_session_age.rs"]
mod holder;
#[path = "../../mdoc-proximity/tests/session_support/mod.rs"]
mod session_support;
#[path = "support/create_signed_batch_request.rs"]
mod signing;
#[path = "../../mdoc-mdl/tests/support/mod.rs"]
mod support;
use mdoc_core::{DocumentRequestId, IsoEncodingProfile as Profile};
use mdoc_crypto::{CryptoError, DocumentResponseKey, EntropySource, ReallyMeCrypto, Sign1Limits};
use mdoc_mdl::{NoDrivingConstraintRules, ProfileKind, ProfilePurpose};
use mdoc_proximity::{ReaderSession, SessionControl, SessionInterruption};
use mdoc_reader::{
    BatchReaderAuthentication, BatchRecipient, BatchVerificationProviders, verify_batch_request,
};
use mdoc_trust::SsiCertificateSignatures;
use rmdoc_proto_codec::v1::{
    BatchAcceptanceDisposition as Disposition, BatchAcceptancePolicy, BatchAgeRequirement,
    BatchEncryptedSource, BatchMultiplicity, BatchResponseReuse, BatchSizePolicy,
    BatchSourceAssociation, BatchVerificationErrorReason as Failure, DocumentInfo,
    ResponseEncryption, VerifyBatchRequest, batch_source_association::Source,
    verify_batch_response::Outcome,
};
use support::TestError;
fn command(profile: Profile, count: usize) -> VerifyBatchRequest {
    let mut result = VerifyBatchRequest::default()
        .with_selection(batch::command(profile, count))
        .with_acceptance(
            BatchAcceptancePolicy::default()
                .with_age_requirement(BatchAgeRequirement::Positive)
                .with_size_policy(BatchSizePolicy::ReportOnly),
        )
        .with_multiplicity(BatchMultiplicity::SingleDocument)
        .with_response_reuse(BatchResponseReuse::Forbid);
    for index in 0..count {
        result.associations.push(
            BatchSourceAssociation::default()
                .with_request_id(u64::try_from(index).unwrap_or(99))
                .with_source(Source::PlainDocumentIndex(
                    u32::try_from(index).unwrap_or(99),
                )),
        );
    }
    result
}
struct Fixed;
impl EntropySource for Fixed {
    fn fill_candidate(&mut self, target: &mut [u8; 32]) -> Result<(), CryptoError> {
        target.fill(5);
        Ok(())
    }
}
#[test]
fn sdk_opens_mixed_carriers_only_with_the_advertised_key_and_original_outer_owner()
-> Result<(), TestError> {
    holder::with_session(Profile::Edition2Draft, |transcript| {
        let recipient =
            DocumentResponseKey::generate(&mut Fixed).map_err(|_| TestError::Missing)?;
        let params =
            mdoc_core::encode_encryption_parameters(recipient.public_key_cbor(), Some(b"request"))?;
        let mut command = command(Profile::Edition2Draft, 2);
        command
            .selection
            .as_option_mut()
            .ok_or(TestError::Missing)?
            .documents
            .get_mut(0)
            .ok_or(TestError::Missing)?
            .information = DocumentInfo::default()
            .with_response_encryption(
                ResponseEncryption::default()
                    .with_tagged_encryption_parameters_cbor(params.as_bytes().to_vec()),
            )
            .into();
        command
            .associations
            .get_mut(0)
            .ok_or(TestError::Missing)?
            .source = Some(Source::Encrypted(
            BatchEncryptedSource::default()
                .with_group_index(0)
                .with_document_index(0),
        ));
        command
            .associations
            .get_mut(1)
            .ok_or(TestError::Missing)?
            .source = Some(Source::PlainDocumentIndex(0));
        let (natives, observed) = session_support::Native::new([batch::message(
            transcript,
            include_bytes!("../../../vectors/batch/mixed-age-response.cbor"),
            Some(20),
        )?]);
        let mut control = session_support::Control::default();
        let mut session = ReaderSession::open(
            batch::input()?,
            transcript,
            &ReallyMeCrypto,
            &ReallyMeCrypto,
            natives,
            &mut control,
        )
        .map_err(|_| TestError::Missing)?;
        let profile =
            create_profile::policy(ProfileKind::Edition2Draft, ProfilePurpose::Identification);
        let profiles = [&profile, &profile];
        let status = certificate::Status::new(None);
        let keys = [BatchRecipient {
            request_id: DocumentRequestId::new(0),
            key: &recipient,
        }];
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
            recipients: &keys,
            reader_authentication: None,
        };
        let result = verify_batch_request(
            &mut session,
            &command,
            &ReallyMeCrypto,
            providers,
            None,
            || Ok(certificate::NOW),
            &mut control,
        );
        let Some(Outcome::Assessed(result)) = result.outcome.as_ref() else {
            return Err(TestError::Missing);
        };
        assert_eq!(
            result
                .acceptance
                .as_option()
                .map(|s| s.disposition.as_known()),
            Some(Some(Disposition::Accepted))
        );
        assert_eq!(result.associations.len(), 2);
        for row in &result.associations {
            assert_eq!(row.disclosures.len(), 1);
            assert_eq!(row.disclosures[0].identifier.as_str(), "age_over_21");
        }
        assert_eq!(
            observed.borrow().closed,
            [mdoc_proximity::ChannelClose::Graceful]
        );
        Ok(())
    })
}
#[test]
fn reader_authenticated_sdk_uses_the_active_session_and_preserves_age_policy()
-> Result<(), TestError> {
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        holder::with_session(profile, |transcript| {
            let command = command(profile, 1);
            let response = batch::signed(transcript, 1)?;
            let (native, observed) = session_support::Native::new([batch::message(
                transcript,
                response.as_bytes(),
                None,
            )?]);
            let mut control = session_support::Control::default();
            let mut session = ReaderSession::open(
                batch::input()?,
                transcript,
                &ReallyMeCrypto,
                &ReallyMeCrypto,
                native,
                &mut control,
            )
            .map_err(|_| TestError::Missing)?;
            let kind = if profile == Profile::Iso2021 {
                ProfileKind::Iso2021
            } else {
                ProfileKind::Edition2Draft
            };
            let policy = create_profile::policy(kind, ProfilePurpose::Identification);
            let policies = [&policy];
            let status = certificate::Status::new(None);
            signing::with_signers(profile, |signers| {
                let providers = BatchVerificationProviders {
                    issuers: &holder::Issuers,
                    certificate_signatures: &SsiCertificateSignatures,
                    certificate_status: &status,
                    profiles: &policies,
                    profile_trust: &holder::Issuers,
                    credential_status: &create_profile::Status::Good,
                    driving_rules: &NoDrivingConstraintRules,
                    calendar: None,
                    issuer_suites: holder::SUITES,
                    device_suites: holder::SUITES,
                    device_limits: Sign1Limits::default(),
                    recipients: &[],
                    reader_authentication: Some(BatchReaderAuthentication {
                        signers,
                        signing_time: certificate::NOW,
                    }),
                };
                let result = verify_batch_request(
                    &mut session,
                    &command,
                    &ReallyMeCrypto,
                    providers,
                    None,
                    || Ok(certificate::NOW),
                    &mut control,
                );
                assert!(matches!(result.outcome, Some(Outcome::Assessed(_))));
                Ok(())
            })?;
            let received = observed.borrow();
            let sent = batch::sent_plaintext(transcript, &received.sent[0])?;
            assert!(
                sent.windows(b"readerAuth".len())
                    .any(|v| v == b"readerAuth")
            );
            assert_eq!(received.closed, [mdoc_proximity::ChannelClose::Graceful]);
            Ok(())
        })?;
    }
    Ok(())
}
#[test]
fn final_profile_work_interruption_suppresses_already_authenticated_values() -> Result<(), TestError>
{
    holder::with_session(Profile::Iso2021, |transcript| {
        let command = command(Profile::Iso2021, 1);
        let response = batch::signed(transcript, 1)?;
        let (native, _) = session_support::Native::new([batch::message(
            transcript,
            response.as_bytes(),
            Some(20),
        )?]);
        let mut initial = session_support::Control::default();
        let mut session = ReaderSession::open(
            batch::input()?,
            transcript,
            &ReallyMeCrypto,
            &ReallyMeCrypto,
            native,
            &mut initial,
        )
        .map_err(|_| TestError::Missing)?;
        struct Control {
            stop: std::rc::Rc<std::cell::Cell<bool>>,
        }
        impl SessionControl for Control {
            fn check(&mut self) -> Result<(), SessionInterruption> {
                if self.stop.get() {
                    Err(SessionInterruption::Cancelled)
                } else {
                    Ok(())
                }
            }
        }
        let stop = std::rc::Rc::new(std::cell::Cell::new(false));
        let mut control = Control {
            stop: std::rc::Rc::clone(&stop),
        };
        let policy = create_profile::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
        let profiles = [&policy];
        let status = certificate::Status::new(None);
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
        let result = verify_batch_request(
            &mut session,
            &command,
            &ReallyMeCrypto,
            providers,
            None,
            || {
                stop.set(true);
                Ok(certificate::NOW)
            },
            &mut control,
        );
        assert_eq!(
            result.outcome,
            Some(Outcome::Failure(Failure::SessionFailed.into()))
        );
        Ok(())
    })
}
