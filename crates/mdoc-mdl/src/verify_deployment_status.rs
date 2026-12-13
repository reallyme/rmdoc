// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthenticatedMdlClaims, CredentialStatusEvidence, DeploymentError,
    DeploymentErrorReason as Reason, DeploymentStatusTransport, EvidenceWindow,
    MdlCredentialStatusProvider, ProfileTrustErrorReason, SsiMdlDeployment,
};
use mdoc_crypto::{DigestAlgorithm, DigestValue, ReallyMeCrypto, Sha2DigestProvider};
use rmdoc_proto::v1::{
    DeploymentAdministrativePolicy as AdministrativePolicy, DeploymentCredentialState as State,
    DeploymentStatusMechanism as Mechanism,
};
use ssi_status::{
    RevocationStatus, TokenStatusListFreshnessPolicy,
    verify_identifier_list_cwt_with_x5chain_and_suite,
    verify_token_status_list_cwt_with_x5chain_and_suite,
};

pub(crate) fn payload_digest(
    claims: &AuthenticatedMdlClaims<'_>,
) -> Result<DigestValue, DeploymentError> {
    ReallyMeCrypto
        .digest(DigestAlgorithm::Sha256, claims.issuer_auth_payload())
        .map_err(|_| Reason::Context.into())
}
pub(crate) fn issuer_digests(
    claims: &AuthenticatedMdlClaims<'_>,
) -> Result<(DigestValue, DigestValue), DeploymentError> {
    let context = claims
        .issuer_profile()
        .certificate_context()
        .ok_or(Reason::Context)?;
    let chain = context.decision().chain().ok_or(Reason::Context)?;
    let leaf = chain.certs.first().ok_or(Reason::Context)?;
    let root = chain.certs.last().ok_or(Reason::Context)?;
    Ok((
        ReallyMeCrypto
            .digest(DigestAlgorithm::Sha256, &leaf.der)
            .map_err(|_| Reason::Context)?,
        ReallyMeCrypto
            .digest(DigestAlgorithm::Sha256, &root.der)
            .map_err(|_| Reason::Context)?,
    ))
}
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
enum Outcome {
    Active { observed: u64, until: u64 },
    Revoked,
}

impl<T: DeploymentStatusTransport> MdlCredentialStatusProvider for SsiMdlDeployment<'_, T> {
    fn credential_status(
        &self,
        claims: &AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<CredentialStatusEvidence, ProfileTrustErrorReason> {
        let _evaluation = self
            .enter_evaluation()
            .map_err(ProfileTrustErrorReason::from)?;
        self.assess_status(claims, now).map_err(Into::into)
    }
}
impl<T: DeploymentStatusTransport> SsiMdlDeployment<'_, T> {
    fn assess_status(
        &self,
        claims: &AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<CredentialStatusEvidence, DeploymentError> {
        self.snapshot.current(now)?;
        let context = claims
            .issuer_profile()
            .certificate_context()
            .ok_or(Reason::Context)?;
        if context.evaluated_at() != now
            || context.decision().evidence().source != Some(self.snapshot.source)
        {
            return Err(Reason::Source.into());
        }
        let fingerprint = payload_digest(claims)?;
        let (signer_fingerprint, anchor_fingerprint) = issuer_digests(claims)?;
        let administrative = self
            .snapshot
            .message
            .administrative_status
            .iter()
            .find(|entry| {
                entry.issuer_auth_payload_sha256.as_ref() == fingerprint.as_bytes()
                    && entry.issuer_certificate_sha256.as_ref() == signer_fingerprint.as_bytes()
                    && entry.iaca_certificate_sha256.as_ref() == anchor_fingerprint.as_bytes()
            });
        if administrative.is_some_and(|entry| entry.state.as_known() == Some(State::Revoked)) {
            return Ok(CredentialStatusEvidence::revoked().with_source(self.snapshot.source));
        }
        let needs_observation = administrative.is_none_or(|entry| {
            entry.state.as_known() != Some(State::Active)
                || crate::validate_deployment::current(
                    self.snapshot.message.not_before,
                    entry.observed_at,
                    entry.valid_until,
                    now,
                )
                .is_err()
                || entry
                    .observed_at
                    .checked_add(self.snapshot.message.status_max_age_seconds)
                    .is_none_or(|end| now >= end)
        });
        let mut observation_error = None;
        let runtime = if needs_observation {
            match self.runtime_evidence(claims, now) {
                Ok(value) => Some(value),
                Err(error) => {
                    observation_error = Some(error);
                    None
                }
            }
        } else {
            None
        };
        let runtime_snapshot = runtime
            .as_ref()
            .and_then(|value| value.as_ref())
            .and_then(|value| value.snapshot.as_ref());
        let incoming = runtime_snapshot.and_then(|value| {
            value.message.administrative_status.iter().find(|entry| {
                entry.issuer_auth_payload_sha256.as_ref() == fingerprint.as_bytes()
                    && entry.issuer_certificate_sha256.as_ref() == signer_fingerprint.as_bytes()
                    && entry.iaca_certificate_sha256.as_ref() == anchor_fingerprint.as_bytes()
            })
        });
        if incoming.is_some_and(|entry| entry.state.as_known() == Some(State::Revoked)) {
            return Ok(CredentialStatusEvidence::revoked()
                .with_source(runtime_snapshot.ok_or(Reason::Context)?.source));
        }
        // Only a fresh affirmative administrative observation can lift an
        // existing suspension. A future, expired or unknown update cannot turn
        // known suspension into the profile's offline-unknown exception.
        let incoming = incoming.filter(|entry| {
            if entry.state.as_known() == Some(State::Active) {
                let current = crate::validate_deployment::current(
                    self.snapshot.message.not_before,
                    entry.observed_at,
                    entry.valid_until,
                    now,
                )
                .is_ok()
                    && entry
                        .observed_at
                        .checked_add(self.snapshot.message.status_max_age_seconds)
                        .is_some_and(|end| now < end);
                if !current {
                    observation_error = Some(Reason::Freshness.into());
                }
                current
            } else {
                entry.state.as_known() != Some(State::Unknown)
                    || administrative
                        .is_none_or(|old| old.state.as_known() != Some(State::Suspended))
            }
        });
        let (administrative, source) = match (administrative, incoming) {
            (Some(old), Some(new)) if new.observed_at > old.observed_at => {
                (Some(new), runtime_snapshot.ok_or(Reason::Context)?.source)
            }
            (Some(old), Some(new))
                if new.observed_at == old.observed_at && new.state != old.state =>
            {
                return Err(Reason::Context.into());
            }
            (Some(old), _) => (Some(old), self.snapshot.source),
            (None, Some(new)) => (Some(new), runtime_snapshot.ok_or(Reason::Context)?.source),
            (None, None) => (None, self.snapshot.source),
        };
        if administrative.is_some_and(|entry| entry.state.as_known() == Some(State::Suspended)) {
            return Ok(CredentialStatusEvidence::suspended().with_source(source));
        }
        let root = context
            .decision()
            .chain()
            .and_then(|chain| chain.certs.last())
            .ok_or(Reason::Context)?;
        let status = &claims.authenticated_mso().status;
        let mut observed = zeroize::Zeroizing::new(u64::MAX);
        // The receipt must expire with every authoritative source used to derive it.
        let source_end = runtime_snapshot
            .filter(|snapshot| snapshot.source == source)
            .map_or(self.snapshot.message.valid_until, |snapshot| {
                snapshot.message.valid_until
            });
        let mut until = zeroize::Zeroizing::new(self.snapshot.message.valid_until.min(source_end));
        let mut failure = observation_error;
        let mut revoked = false;
        if let Some(status) = status {
            let mut outcomes = Vec::new();
            outcomes
                .try_reserve_exact(2)
                .map_err(|_| Reason::Resource)?;
            if let Some(reference) = status.identifier_list_ref() {
                outcomes.push(self.check_identifier(reference, &root.der, now));
            }
            if let Some(reference) = status.status_list_ref() {
                outcomes.push(self.check_index(reference, &root.der, now));
            }
            if outcomes.is_empty() {
                return Err(Reason::Configuration.into());
            }
            // Check both advertised mechanisms. A later authenticated revocation
            // dominates an earlier good or unavailable source; neither disappears.
            for outcome in outcomes {
                match outcome {
                    Ok(Outcome::Revoked) => revoked = true,
                    Ok(Outcome::Active {
                        observed: start,
                        until: end,
                    }) => {
                        *observed = (*observed).min(start);
                        *until = (*until).min(end);
                    }
                    Err(error) => {
                        // An unavailable source cannot hide an obtained invalid
                        // response and turn it into the offline-unknown exception.
                        if failure.is_none_or(|previous| {
                            previous.reason() == Reason::Unavailable
                                && error.reason() != Reason::Unavailable
                        }) {
                            failure = Some(error);
                        }
                    }
                }
            }
        }
        if revoked {
            return Ok(CredentialStatusEvidence::revoked().with_source(self.snapshot.source));
        }
        let allow_unknown = self.snapshot.message.administrative_policy.as_known()
            == Some(AdministrativePolicy::AllowProfileUnknown);
        let mut unknown = false;
        if let Some(error) = failure {
            if error.reason() == Reason::Unavailable && allow_unknown {
                unknown = true;
            } else {
                return Err(error);
            }
        }
        // Administrative state remains independent of technical MSO revocation.
        // Unknown is permitted only by two explicit policies: this provisioned
        // choice and the consumer's short-lived-MSO policy. It is never Good.
        let Some(administrative) = administrative else {
            return if allow_unknown {
                Ok(CredentialStatusEvidence::unknown().with_source(source))
            } else {
                Err(Reason::Unavailable.into())
            };
        };
        if administrative.state.as_known() != Some(State::Active) {
            return if allow_unknown {
                Ok(CredentialStatusEvidence::unknown().with_source(source))
            } else {
                Err(Reason::Unavailable.into())
            };
        }
        if crate::validate_deployment::current(
            self.snapshot.message.not_before,
            administrative.observed_at,
            administrative.valid_until,
            now,
        )
        .is_err()
        {
            return if allow_unknown {
                Ok(CredentialStatusEvidence::unknown().with_source(source))
            } else {
                Err(Reason::Freshness.into())
            };
        }
        let administrative_end = administrative
            .observed_at
            .checked_add(self.snapshot.message.status_max_age_seconds)
            .ok_or(Reason::Freshness)?;
        if now >= administrative_end {
            return if allow_unknown {
                Ok(CredentialStatusEvidence::unknown().with_source(source))
            } else {
                Err(Reason::Freshness.into())
            };
        }
        if unknown {
            return Ok(CredentialStatusEvidence::unknown().with_source(source));
        }
        *observed = (*observed).min(administrative.observed_at);
        *until = (*until)
            .min(administrative.valid_until)
            .min(administrative_end);
        Ok(CredentialStatusEvidence::good(
            EvidenceWindow::new(self.snapshot.message.not_before, *observed, *until)
                .map_err(|_| Reason::Freshness)?,
        )
        .with_source(source))
    }

    fn endpoint(
        &self,
        uri: &str,
        mechanism: Mechanism,
    ) -> Result<&rmdoc_proto::v1::DeploymentStatusEndpoint, DeploymentError> {
        self.snapshot
            .message
            .status_endpoints
            .iter()
            .find(|entry| {
                entry.uri.as_str() == uri && entry.mechanism.as_known() == Some(mechanism)
            })
            .ok_or(Reason::Unavailable.into())
    }
    fn check_identifier(
        &self,
        reference: &ssi_mdoc::MdocIdentifierList,
        iaca: &[u8],
        now: u64,
    ) -> Result<Outcome, DeploymentError> {
        let endpoint = self.endpoint(reference.uri(), Mechanism::IdentifierList)?;
        let bytes = self.transport.retrieve(endpoint, now)?;
        let validator = crate::validate_status_certificate::StatusCertificateValidator::new(
            self,
            reference.certificate_der().unwrap_or(iaca),
            endpoint,
            now,
        )?;
        let verified = verify_identifier_list_cwt_with_x5chain_and_suite(
            bytes.as_slice(),
            validator.suite(),
            &validator,
            reference.uri(),
            now,
            self.freshness(),
        )
        .map_err(|_| Reason::StatusAuthentication)?;
        let result = verified
            .status(reference.identifier())
            .map_err(|_| Reason::StatusAuthentication)?;
        self.outcome(
            result,
            verified.issued_at(),
            verified.expires_at(),
            verified.ttl(),
        )
    }
    fn check_index(
        &self,
        reference: &ssi_mdoc::MdocStatusList,
        iaca: &[u8],
        now: u64,
    ) -> Result<Outcome, DeploymentError> {
        let endpoint = self.endpoint(reference.uri(), Mechanism::IndexedList)?;
        let bytes = self.transport.retrieve(endpoint, now)?;
        let validator = crate::validate_status_certificate::StatusCertificateValidator::new(
            self,
            reference.certificate_der().unwrap_or(iaca),
            endpoint,
            now,
        )?;
        let verified = verify_token_status_list_cwt_with_x5chain_and_suite(
            bytes.as_slice(),
            validator.suite(),
            &validator,
            reference.uri(),
            now,
            self.freshness(),
        )
        .map_err(|_| Reason::StatusAuthentication)?;
        let index = usize::try_from(reference.index()).map_err(|_| Reason::Resource)?;
        let status = verified
            .revocation_status(index)
            .map_err(|_| Reason::StatusAuthentication)?;
        let claims = verified.claims();
        self.outcome(
            status,
            claims.iat,
            claims.exp.ok_or(Reason::StatusAuthentication)?,
            claims.ttl,
        )
    }
    fn freshness(&self) -> TokenStatusListFreshnessPolicy {
        TokenStatusListFreshnessPolicy {
            max_age_secs: self.snapshot.message.status_max_age_seconds,
        }
    }
    fn outcome(
        &self,
        status: RevocationStatus,
        observed: u64,
        expires: u64,
        ttl: Option<u64>,
    ) -> Result<Outcome, DeploymentError> {
        match status {
            RevocationStatus::Revoked => Ok(Outcome::Revoked),
            RevocationStatus::Active => {
                let lifetime = ttl.map_or(self.snapshot.message.status_max_age_seconds, |ttl| {
                    ttl.min(self.snapshot.message.status_max_age_seconds)
                });
                let until = observed
                    .checked_add(lifetime)
                    .ok_or(Reason::Freshness)?
                    .min(expires);
                Ok(Outcome::Active { observed, until })
            }
            _ => Err(Reason::StatusAuthentication.into()),
        }
    }
}
