// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Actual batch SDK composition with authenticated, post-exchange source observations.
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "support/create_exchange.rs"]
mod exchange;
use certificate as trust;
#[path = "support/create_batch_command.rs"]
mod batch;
#[path = "../../mdoc-mdl/tests/support/create_profile.rs"]
mod create_profile;

#[path = "../../mdoc-mdl/tests/support/mod.rs"]
mod support;

use buffa::{DecodeOptions, Message};
use exchange::{Entropy, Events, Factory, HolderAction, TestError};
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider, Sign1Limits};
use mdoc_mdl::{
    AuthenticatedMdlClaims, DeploymentError, DeploymentErrorReason, DeploymentStatusCwt,
    DeploymentStatusTransport, MdlCalendarDate, MdlIssuerSubject, MdlPolicyClock, ProfileError,
    ProfileErrorReason, ProfileKind, ProfilePurpose, SsiMdlDeployment, TrustedDeploymentSnapshot,
    UtcMdlPolicyClock,
};
use mdoc_proximity::{ChannelClose, SessionControl, SessionInterruption};
use mdoc_reader::{BatchVerificationProviders, FreshReaderOperation};
use mdoc_trust::SsiCertificateSignatures;
use rmdoc_proto_codec::v1::{
    BatchAcceptanceDisposition, BatchAcceptancePolicy, BatchAgeRequirement, BatchMultiplicity,
    BatchResponseReuse, BatchSizePolicy, BatchSourceAssociation, BatchVerificationErrorReason,
    DeploymentAdministrativePolicy, DeploymentAdministrativeStatus, DeploymentCredentialState,
    DeploymentIssuerQualification, DeploymentProfile, DeploymentStatusEndpoint,
    DeploymentTrustSnapshot, VerifyBatchRequest, VerifyBatchResponse,
    batch_source_association::Source, verify_batch_response::Outcome,
};
use ssi_trust::TrustSourceEvidence;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use zeroize::Zeroizing;

const SOURCE: TrustSourceEvidence = TrustSourceEvidence {
    source_id: [1; 32],
    snapshot_id: [2; 32],
};
const STATUS_SOURCE: TrustSourceEvidence = TrustSourceEvidence {
    source_id: [4; 32],
    snapshot_id: [5; 32],
};
fn provisioning() -> DeploymentTrustSnapshot {
    let mut message = DeploymentTrustSnapshot::default();
    message.source_id = SOURCE.source_id.to_vec().into();
    message.snapshot_id = SOURCE.snapshot_id.to_vec().into();
    message.not_before = certificate::NOW - 1;
    message.observed_at = certificate::NOW;
    message.valid_until = certificate::NOW + 3600;
    message.administrative_policy = DeploymentAdministrativePolicy::RequireCurrentRecord.into();
    message.status_max_age_seconds = 60;
    message.administrative_source_id = STATUS_SOURCE.source_id.to_vec().into();
    let mut issuer = DeploymentIssuerQualification::default();
    issuer.iaca_certificate_der = certificate::PROFILE_ROOT.to_vec().into();
    issuer.country = "US".to_owned().into();
    issuer.jurisdiction = "UT".to_owned().into();
    issuer.profile = DeploymentProfile::Iso2021.into();
    issuer.not_before = message.not_before;
    issuer.observed_at = message.observed_at;
    issuer.valid_until = message.valid_until;
    message.issuers.push(issuer);
    message
}
#[derive(Clone, Copy)]
enum Case {
    Active,
    Suspended,
    Revoked,
    Unknown,
    WrongSource,
    WrongSigner,
    Future,
    Stale,
    Unavailable,
}
struct SourceService {
    case: Case,
    calls: Cell<u32>,
    events: Rc<RefCell<Events>>,
}
fn hash(bytes: &[u8]) -> Result<Vec<u8>, DeploymentError> {
    ReallyMeCrypto
        .digest(DigestAlgorithm::Sha256, bytes)
        .map(|digest| digest.as_bytes().to_vec())
        .map_err(|_| DeploymentErrorReason::Context.into())
}
impl DeploymentStatusTransport for SourceService {
    fn observe_administration(
        &self,
        claims: &AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<Option<TrustedDeploymentSnapshot>, DeploymentError> {
        assert_eq!(self.events.borrow().closes, [ChannelClose::Graceful]);
        assert_eq!(now, certificate::NOW);
        self.calls.set(self.calls.get() + 1);
        if matches!(self.case, Case::Unavailable) {
            return Err(DeploymentErrorReason::Unavailable.into());
        }
        let owner = claims
            .issuer_profile()
            .certificate_context()
            .ok_or(DeploymentErrorReason::Context)?;
        let chain = owner
            .decision()
            .chain()
            .ok_or(DeploymentErrorReason::Context)?;
        let leaf = chain.certs.first().ok_or(DeploymentErrorReason::Context)?;
        let root = chain.certs.last().ok_or(DeploymentErrorReason::Context)?;
        let mut message = provisioning();
        let source = if matches!(self.case, Case::WrongSource) {
            SOURCE
        } else {
            STATUS_SOURCE
        };
        message.source_id = source.source_id.to_vec().into();
        message.snapshot_id = source.snapshot_id.to_vec().into();
        let mut record = DeploymentAdministrativeStatus::default();
        record.issuer_auth_payload_sha256 = hash(claims.issuer_auth_payload())?.into();
        record.issuer_certificate_sha256 = if matches!(self.case, Case::WrongSigner) {
            vec![9; 32]
        } else {
            hash(&leaf.der)?
        }
        .into();
        record.iaca_certificate_sha256 = hash(&root.der)?.into();
        record.state = match self.case {
            Case::Suspended => DeploymentCredentialState::Suspended,
            Case::Revoked => DeploymentCredentialState::Revoked,
            Case::Unknown => DeploymentCredentialState::Unknown,
            _ => DeploymentCredentialState::Active,
        }
        .into();
        record.observed_at = if matches!(self.case, Case::Future) {
            now + 1
        } else {
            now
        };
        record.valid_until = now + 30;
        if matches!(self.case, Case::Stale) {
            record.observed_at = now - 1;
            record.valid_until = now;
        }
        message.administrative_status.push(record);
        Ok(Some(TrustedDeploymentSnapshot::from_trusted_source(
            message, source,
        )?))
    }
    fn retrieve(
        &self,
        _: &DeploymentStatusEndpoint,
        _: u64,
    ) -> Result<DeploymentStatusCwt, DeploymentError> {
        Err(DeploymentErrorReason::Unavailable.into())
    }
}
struct Control;
impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        Ok(())
    }
}
struct Calendar {
    invalid: bool,
    clocks: Cell<u32>,
    dates: Cell<u32>,
}
impl MdlPolicyClock for Calendar {
    fn now_unix_seconds(&self) -> Result<u64, ProfileError> {
        self.clocks.set(self.clocks.get() + 1);
        Err(ProfileErrorReason::ClockRange.into())
    }
    fn issuer_calendar_date(
        &self,
        issuer: &MdlIssuerSubject,
        unix: u64,
    ) -> Result<MdlCalendarDate, ProfileError> {
        self.dates.set(self.dates.get() + 1);
        if self.invalid {
            Err(ProfileErrorReason::ClockRange.into())
        } else {
            UtcMdlPolicyClock::new(certificate::NOW).issuer_calendar_date(issuer, unix)
        }
    }
}
fn run(case: Case, invalid_calendar: bool) -> Result<(VerifyBatchResponse, u32), TestError> {
    exchange::with_plan(IsoEncodingProfile::Iso2021, |selection| {
        let mut command = VerifyBatchRequest::default()
            .with_selection(batch::command(IsoEncodingProfile::Iso2021, 2))
            .with_acceptance(
                BatchAcceptancePolicy::default()
                    .with_age_requirement(BatchAgeRequirement::Positive)
                    .with_size_policy(BatchSizePolicy::ReportOnly),
            )
            .with_multiplicity(BatchMultiplicity::SingleDocument)
            .with_response_reuse(BatchResponseReuse::Forbid);
        for index in 0..2_u32 {
            command.associations.push(
                BatchSourceAssociation::default()
                    .with_request_id(u64::from(index))
                    .with_source(Source::PlainDocumentIndex(index)),
            );
        }
        let events = Rc::new(RefCell::new(Events::default()));
        let source = SourceService {
            case,
            calls: Cell::new(0),
            events: Rc::clone(&events),
        };
        let snapshot = TrustedDeploymentSnapshot::from_trusted_source(provisioning(), SOURCE)
            .map_err(|_| TestError::Fixture)?;
        let certificates = certificate::Status::new(None);
        let deployment = SsiMdlDeployment::new(
            &snapshot,
            &[3; 32],
            &source,
            &SsiCertificateSignatures,
            &certificates,
        )
        .map_err(|_| TestError::Fixture)?;
        let calendar = Calendar {
            invalid: invalid_calendar,
            clocks: Cell::new(0),
            dates: Cell::new(0),
        };
        let policy = create_profile::policy(ProfileKind::Iso2021, ProfilePurpose::Identification);
        let profiles = [&policy, &policy];
        let providers = BatchVerificationProviders {
            issuers: &deployment,
            certificate_signatures: &SsiCertificateSignatures,
            certificate_status: &certificates,
            profiles: &profiles,
            profile_trust: &deployment,
            credential_status: &deployment,
            driving_rules: &deployment,
            calendar: Some(&calendar),
            issuer_suites: &[mdoc_crypto::Sign1Suite::Es256P256],
            device_suites: &[mdoc_crypto::Sign1Suite::Es256P256],
            device_limits: Sign1Limits::default(),
            recipients: &[],
            reader_authentication: None,
        };
        let mut factory = Factory {
            context: selection.context(),
            action: HolderAction::Batch {
                count: 2,
                positive: true,
                bad_last: false,
            },
            events: Rc::clone(&events),
        };
        let mut entropy = Entropy(3, 0);
        let input = Zeroizing::new(command.encode_to_vec());
        let output = FreshReaderOperation {
            selection,
            factory: &mut factory,
            crypto: &ReallyMeCrypto,
            entropy: &mut entropy,
            control: &mut Control,
        }
        .verify_batch_protobuf(&input, providers, || Ok(certificate::NOW))?;
        assert_eq!(
            calendar.clocks.get(),
            0,
            "calendar must never replace actual receive epoch"
        );
        assert_eq!(events.borrow().closes, [ChannelClose::Graceful]);
        Ok((
            DecodeOptions::new()
                .reject_unknown_fields()
                .decode_from_slice::<VerifyBatchResponse>(&output)?,
            source.calls.get(),
        ))
    })
}
#[test]
fn source_observations_run_after_exchange_and_bind_each_actual_authenticated_document()
-> Result<(), TestError> {
    let (response, calls) = run(Case::Active, false)?;
    let Some(Outcome::Assessed(result)) = response.outcome.as_ref() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(
        result
            .acceptance
            .as_option()
            .and_then(|value| value.disposition.as_known()),
        Some(BatchAcceptanceDisposition::Accepted)
    );
    assert_eq!(result.associations.len(), 2);
    assert_eq!(calls, 2);
    Ok(())
}
#[test]
fn failed_authority_status_or_calendar_never_releases_a_partial_batch() -> Result<(), TestError> {
    for case in [
        Case::Suspended,
        Case::Revoked,
        Case::Unknown,
        Case::WrongSource,
        Case::WrongSigner,
        Case::Future,
        Case::Stale,
        Case::Unavailable,
    ] {
        let (response, _) = run(case, false)?;
        assert_eq!(
            response.outcome,
            Some(Outcome::Failure(
                BatchVerificationErrorReason::ProfileRejected.into()
            ))
        );
    }
    let (response, _) = run(Case::Active, true)?;
    assert_eq!(
        response.outcome,
        Some(Outcome::Failure(
            BatchVerificationErrorReason::ProfileRejected.into()
        ))
    );
    Ok(())
}
