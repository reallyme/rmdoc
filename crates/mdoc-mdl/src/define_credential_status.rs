// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthenticatedMdlClaims, EvidenceWindow, ProfileError, ProfileErrorReason,
    ProfileTrustErrorReason,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Credential status classification from a trusted status/administrative service.
/// Scalar projection is explicit; owned evidence clears its stored code on drop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialState {
    /// Current good status for the exact authenticated credential reference.
    Good,
    /// Authoritative temporary administrative suspension; always rejects.
    Suspended,
    /// Known revocation; always rejects regardless of short-lived policy.
    Revoked,
    /// No authenticated status conclusion, including offline/unavailable cases.
    Unknown,
}
const STATUS_UNKNOWN: u8 = 0;
const STATUS_GOOD: u8 = 1;
const STATUS_REVOKED: u8 = 2;
const STATUS_SUSPENDED: u8 = 3;
/// Protected status observation, bound by the provider call to authenticated input.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CredentialStatusEvidence {
    state: u8,
    window: Option<EvidenceWindow>,
    source: Option<zeroize::Zeroizing<[[u8; 32]; 2]>>,
}
impl CredentialStatusEvidence {
    /// Supply a current authenticated good-status observation.
    #[must_use]
    pub const fn good(window: EvidenceWindow) -> Self {
        Self {
            state: STATUS_GOOD,
            window: Some(window),
            source: None,
        }
    }
    /// Supply authenticated known revocation, which cannot be waived by local freshness.
    #[must_use]
    pub const fn revoked() -> Self {
        Self {
            state: STATUS_REVOKED,
            window: None,
            source: None,
        }
    }
    /// Supply authoritative temporary administrative suspension.
    #[must_use]
    pub const fn suspended() -> Self {
        Self {
            state: STATUS_SUSPENDED,
            window: None,
            source: None,
        }
    }
    /// Report no status conclusion; never treated as good status.
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            state: STATUS_UNKNOWN,
            window: None,
            source: None,
        }
    }
    /// Retain the authenticated deployment source identity. Providers remain
    /// responsible for source authentication and actual credential binding.
    #[must_use]
    pub fn with_source(mut self, source: ssi_trust::TrustSourceEvidence) -> Self {
        self.source = Some(zeroize::Zeroizing::new([
            source.source_id,
            source.snapshot_id,
        ]));
        self
    }
    /// Explicit metadata copy for audit; it is not a transferable status proof.
    #[must_use]
    pub fn source(&self) -> Option<ssi_trust::TrustSourceEvidence> {
        self.source
            .as_ref()
            .map(|value| ssi_trust::TrustSourceEvidence {
                source_id: value[0],
                snapshot_id: value[1],
            })
    }
    /// Project the state code explicitly, without disclosing raw status evidence.
    /// # Errors
    /// Returns a fixed contract reason for inconsistent internal state.
    pub fn state(&self) -> Result<CredentialState, ProfileError> {
        match self.state {
            STATUS_GOOD => Ok(CredentialState::Good),
            STATUS_REVOKED => Ok(CredentialState::Revoked),
            STATUS_SUSPENDED => Ok(CredentialState::Suspended),
            STATUS_UNKNOWN => Ok(CredentialState::Unknown),
            _ => Err(ProfileErrorReason::ProviderContract.into()),
        }
    }
    pub(crate) fn check_good(&self, now: u64, max_age: u64) -> Result<(), ProfileError> {
        self.window
            .as_ref()
            .ok_or(ProfileErrorReason::ProviderContract)?
            .check(now, max_age)
    }
}
/// Trusted status adapter; receives actual authenticated MSO/credential context.
/// Implementations bind verified signed status or authoritative administrative
/// evidence to this credential, apply SSI status/trust policy and control URI
/// acquisition. This library never automatically follows credential-supplied URLs.
pub trait MdlCredentialStatusProvider {
    /// Assess this exact authenticated issuer document, preserving unknown outcomes.
    /// # Errors
    /// Returns fixed trust/status service reasons without raw evidence.
    fn credential_status(
        &self,
        claims: &AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<CredentialStatusEvidence, ProfileTrustErrorReason>;
}
/// Explicit credential freshness choice; authority/path freshness remains mandatory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialFreshnessPolicy {
    /// Require current authenticated credential status within a local age bound.
    RequireStatus {
        /// Local maximum observation age, not a standards constant.
        max_age_seconds: u64,
    },
    /// Permit unknown status only within a configured short technical MSO interval.
    ShortLivedMso {
        /// Explicit local maximum technical validity duration.
        max_duration_seconds: u64,
        /// Maximum age for any good-status evidence actually supplied.
        max_status_age_seconds: u64,
    },
}
/// Assurance actually achieved, kept distinct from final holder or legal acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusAssurance {
    /// Authenticated current credential status checked within local freshness bounds.
    FreshCredentialStatus,
    /// Unknown status allowed only within the explicitly bounded technical interval.
    ShortLivedTechnicalWindow,
}
impl core::fmt::Debug for CredentialStatusEvidence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CredentialStatusEvidence(REDACTED)")
    }
}
