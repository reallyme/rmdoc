// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{OpenedRequestCoverage, SsiMsoContentBindings};
use mdoc_core::{
    DeviceAuthenticationKind, EncodedProximityTranscript, ResponseDocument,
    UnverifiedDisclosureMatch,
};
use mdoc_crypto::{Sign1Limits, Sign1Suite};
use mdoc_trust::{IssuerCertificateScope, IssuerTrustError, SsiIssuerTrustContext};
use ssi_revocation::StatusChecker;
use ssi_trust::{SignatureVerifier, TrustConfig};
use zeroize::ZeroizeOnDrop;

/// Trusted issuer policy for each actual document in one response.
/// These are capabilities, not serialized SDK messages or wallet success flags.
pub trait RequestIssuerPolicy {
    /// Select a configured scope for this bounded, still-untrusted document.
    /// # Errors
    /// Return a fixed reason when no configured scope is applicable.
    fn scope(
        &self,
        document: &ResponseDocument<'_>,
    ) -> Result<IssuerCertificateScope, IssuerTrustError>;
    /// Build configuration at the tentative signing timestamp from the same document.
    /// Final signature verification must precede any irreversible decision.
    /// # Errors
    /// Return fixed configuration/provider reasons without credential text.
    fn configuration(
        &self,
        document: &ResponseDocument<'_>,
        signed: u64,
    ) -> Result<TrustConfig, IssuerTrustError>;
}

/// Explicit providers, trusted snapshot and device policy for one response.
pub struct RequestAuthenticationPolicy<'a, K> {
    /// One trusted current time shared by all certificate-status evaluations.
    pub now: u64,
    /// Shared certificate signature provider.
    pub certificate_signatures: &'a dyn SignatureVerifier,
    /// Required certificate status provider.
    pub certificate_status: &'a dyn StatusChecker,
    /// Actual issuer-policy owner used for each document.
    pub issuers: &'a dyn RequestIssuerPolicy,
    /// Exact allowed device signature registrations.
    pub device_suites: &'a [Sign1Suite],
    /// Local detached-signature work limits.
    pub device_limits: Sign1Limits,
    /// Active reader agreement key; mandatory when any device proof is a MAC.
    pub reader_key: Option<&'a K>,
}

/// Assessment of one original request's issuer filter, after actual issuer proof.
/// Copying this public disposition does not construct an authenticated receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuerFilterAssessment {
    /// This request did not contain an issuer filter.
    NotRequested,
    /// An exact original requested identifier matched the authenticated signer AKI.
    Matched,
}

pub(crate) struct AuthenticatedAssociationData<'a> {
    pub(crate) association: &'a UnverifiedDisclosureMatch<'a>,
    pub(crate) content: &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
    pub(crate) mechanism: DeviceAuthenticationKind,
    pub(crate) issuer: IssuerFilterAssessment,
}

/// Scoped authenticated coverage. All protected issuer/MSO/content owners remain
/// alive until the consumer returns. Construction is private and atomic: a later
/// invalid document prevents the consumer from observing an earlier success.
/// This establishes authentication and coverage, not holder consent, proof that
/// the supplied request was sent, mDL age substitution or legal acceptance.
///
/// A consumer cannot return the arena-borrowed proof or its contents:
/// ```compile_fail
/// use mdoc_core::EncodedProximityTranscript;
/// use mdoc_crypto::{P256KeyAgreementProvider, ReallyMeCrypto};
/// use mdoc_verifier::{
///     OpenedRequestCoverage, RequestAuthenticationPolicy, with_authenticated_request_coverage,
/// };
/// fn invalid(
///     coverage: &OpenedRequestCoverage<'_>,
///     transcript: &EncodedProximityTranscript<'_>,
///     policy: RequestAuthenticationPolicy<
///         '_,
///         <ReallyMeCrypto as P256KeyAgreementProvider>::KeyPair,
///     >,
/// ) {
///     let _escaped = with_authenticated_request_coverage(
///         coverage,
///         transcript,
///         &ReallyMeCrypto,
///         policy,
///         |proof| proof,
///     );
/// }
/// ```
/// Callers cannot forge an aggregate proof:
/// ```compile_fail
/// use mdoc_verifier::AuthenticatedRequestCoverage;
/// let _proof = AuthenticatedRequestCoverage {
///     coverage: todo!(),
///     transcript: todo!(),
///     records: &[],
///     unique_documents: 0,
/// };
/// ```
pub struct AuthenticatedRequestCoverage<'a> {
    pub(crate) coverage: &'a OpenedRequestCoverage<'a>,
    pub(crate) transcript: &'a EncodedProximityTranscript<'a>,
    pub(crate) records: &'a [AuthenticatedAssociationData<'a>],
    pub(crate) unique_documents: usize,
}
impl ZeroizeOnDrop for AuthenticatedRequestCoverage<'_> {}
impl<'a> AuthenticatedRequestCoverage<'a> {
    /// Borrow the original structural coverage, including optional size hints.
    #[must_use]
    pub const fn structural(&self) -> &'a OpenedRequestCoverage<'a> {
        self.coverage
    }
    /// Borrow the actual transcript used for all plain and opened proofs.
    #[must_use]
    pub const fn transcript(&self) -> &'a EncodedProximityTranscript<'a> {
        self.transcript
    }
    /// Count authenticated actual documents; explicit association reuse adds none.
    #[must_use]
    pub const fn unique_document_count(&self) -> usize {
        self.unique_documents
    }
    /// Iterate associations in caller order with their actual protected contents.
    pub fn associations(&self) -> impl Iterator<Item = AuthenticatedRequestAssociation<'_>> {
        self.records
            .iter()
            .map(|record| AuthenticatedRequestAssociation {
                owner: self,
                record,
            })
    }
}
impl core::fmt::Debug for AuthenticatedRequestCoverage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthenticatedRequestCoverage(REDACTED)")
    }
}

/// One original association whose document and issuer filter were authenticated.
/// Its content cannot outlive its actual association owner:
/// ```compile_fail
/// use mdoc_trust::SsiIssuerTrustContext;
/// use mdoc_verifier::{AuthenticatedRequestAssociation, SsiMsoContentBindings};
/// fn invalid<'a>(
///     proof: AuthenticatedRequestAssociation<'_>,
/// ) -> &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext> {
///     proof.content()
/// }
/// ```
pub struct AuthenticatedRequestAssociation<'a> {
    owner: &'a AuthenticatedRequestCoverage<'a>,
    record: &'a AuthenticatedAssociationData<'a>,
}
impl ZeroizeOnDrop for AuthenticatedRequestAssociation<'_> {}
impl<'a> AuthenticatedRequestAssociation<'a> {
    /// Borrow the sealed aggregate owner and its session/source bindings.
    #[must_use]
    pub const fn owner(&self) -> &'a AuthenticatedRequestCoverage<'a> {
        self.owner
    }
    /// Borrow the exact original request/document association.
    #[must_use]
    pub const fn source(&self) -> &'a UnverifiedDisclosureMatch<'a> {
        self.record.association
    }
    /// Borrow actual authenticated issuer, MSO, item and device-grant evidence.
    #[must_use]
    pub const fn content(&self) -> &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext> {
        self.record.content
    }
    /// Return the device mechanism verified for this actual document.
    #[must_use]
    pub const fn device_authentication(&self) -> DeviceAuthenticationKind {
        self.record.mechanism
    }
    /// Return the result for this association's exact issuer filter.
    #[must_use]
    pub const fn issuer_filter(&self) -> IssuerFilterAssessment {
        self.record.issuer
    }
}
impl core::fmt::Debug for AuthenticatedRequestAssociation<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthenticatedRequestAssociation(REDACTED)")
    }
}
