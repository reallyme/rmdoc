// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Explicit synthetic administrative-status capability, separate from PKIX status.
use mdoc_mdl::{
    AuthenticatedMdlClaims, CredentialFreshnessPolicy, CredentialStatusEvidence, EvidenceWindow,
    MdlCredentialStatusProvider, MdlProfilePolicy, ProfileKind, ProfilePurpose,
    ProfileTrustErrorReason,
};
pub fn policy(kind: ProfileKind, purpose: ProfilePurpose<'_>) -> MdlProfilePolicy<'_> {
    MdlProfilePolicy::new(
        kind,
        purpose,
        60,
        CredentialFreshnessPolicy::RequireStatus {
            max_age_seconds: 60,
        },
    )
}
pub enum Status {
    Good,
    Revoked,
}
impl MdlCredentialStatusProvider for Status {
    fn credential_status(
        &self,
        _: &AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<CredentialStatusEvidence, ProfileTrustErrorReason> {
        match self {
            Self::Revoked => Ok(CredentialStatusEvidence::revoked()),
            Self::Good => Ok(CredentialStatusEvidence::good(
                EvidenceWindow::new(
                    now.checked_sub(1)
                        .ok_or(ProfileTrustErrorReason::Contract)?,
                    now,
                    now.checked_add(60)
                        .ok_or(ProfileTrustErrorReason::Contract)?,
                )
                .map_err(|_| ProfileTrustErrorReason::Contract)?,
            )),
        }
    }
}
