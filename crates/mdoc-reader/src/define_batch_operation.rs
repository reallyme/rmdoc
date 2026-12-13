// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::DocumentRequestId;
use mdoc_crypto::{DocumentResponseKey, Sign1Limits, Sign1Suite};
use mdoc_mdl::MdlProfilePolicy;
use mdoc_proximity::ReaderRequestSigner;
use mdoc_verifier::RequestIssuerPolicy;
use ssi_revocation::StatusChecker;
use ssi_trust::SignatureVerifier;

/// An original request index and its protected, non-exported HPKE recipient.
/// This is an injected key capability, never an application message DTO.
pub struct BatchRecipient<'a> {
    /// Original request-array position whose public parameters advertise this key.
    pub request_id: DocumentRequestId,
    /// Actual private-key owner; it remains alive through authenticated opening.
    pub key: &'a DocumentResponseKey,
}

/// Explicit current reader credentials and non-exporting signers for this operation.
pub struct BatchReaderAuthentication<'a> {
    /// Selected per-document or whole-request signers.
    pub signers: &'a [ReaderRequestSigner<'a>],
    /// Trusted signing snapshot, identical to each current credential's evaluation.
    pub signing_time: u64,
}

/// Deployment capabilities for aggregate mDL verification. Application messages
/// cannot supply trust-success flags, keys, clocks or issuer qualification.
/// Profile policies follow original request order, including optional requests.
/// The caller owns all providers through the synchronous operation; networking
/// providers must honor the deployment's cancellation and deadline policy.
pub struct BatchVerificationProviders<'a, T, S, C> {
    /// Actual issuer path policy for each received source.
    pub issuers: &'a dyn RequestIssuerPolicy,
    /// Shared certificate signature verification capability.
    pub certificate_signatures: &'a dyn SignatureVerifier,
    /// Authoritative certificate-status capability.
    pub certificate_status: &'a dyn StatusChecker,
    /// One immutable selected mDL profile/purpose per original requested document.
    pub profiles: &'a [&'a MdlProfilePolicy<'a>],
    /// Authoritative issuer qualification and profile trust capability.
    pub profile_trust: &'a T,
    /// Credential administrative status, separate from certificate revocation.
    pub credential_status: &'a S,
    /// Deployed jurisdictional driving rules for selected driving purposes.
    pub driving_rules: &'a C,
    /// Jurisdictional calendar conversion only. None explicitly selects UTC.
    /// The operation retains its actual receive-time epoch instead of using this
    /// capability's clock; it must not replace the verified transaction snapshot.
    pub calendar: Option<&'a dyn mdoc_mdl::MdlPolicyClock>,
    /// Exact allowed issuer signature registrations for mDL profile verification.
    pub issuer_suites: &'a [Sign1Suite],
    /// Exact allowed device signature registrations. Empty forbids signatures
    /// without disabling the ISO MAC path under the actual reader key.
    pub device_suites: &'a [Sign1Suite],
    /// Local detached-device-signature limits.
    pub device_limits: Sign1Limits,
    /// Explicit protected recipient owners for advertised encrypted responses.
    pub recipients: &'a [BatchRecipient<'a>],
    /// Optional required reader authentication, selected by the trusted deployment.
    pub reader_authentication: Option<BatchReaderAuthentication<'a>>,
}

// These capabilities borrow actual protected key/provider owners. Only the
// reader signing snapshot is copied here; erase it when this scope ends.
impl zeroize::ZeroizeOnDrop for BatchRecipient<'_> {}
impl Drop for BatchReaderAuthentication<'_> {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.signing_time);
    }
}
impl zeroize::ZeroizeOnDrop for BatchReaderAuthentication<'_> {}
// Every provider field is a shared borrow, a public suite list or a scalar
// limit; this aggregate owns no sensitive bytes for any T, S or C.
impl<T, S, C> zeroize::ZeroizeOnDrop for BatchVerificationProviders<'_, T, S, C> {}
