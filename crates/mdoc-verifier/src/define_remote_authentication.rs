// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_authenticated_coverage::AuthenticatedAssociationData;
use crate::{
    IssuerFilterAssessment, OpenedRequestCoverage, RequestIssuerPolicy, SsiMsoContentBindings,
};
use mdoc_core::{ExpectedRemoteTranscript, UnverifiedDisclosureMatch};
use mdoc_crypto::{Sign1Limits, Sign1Suite};
use mdoc_trust::SsiIssuerTrustContext;
use ssi_revocation::StatusChecker;
use ssi_trust::SignatureVerifier;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Trusted per-document providers for remote detached signatures. No proximity
/// reader key or hardware agreement capability is required for this operation.
pub struct RemoteRequestAuthenticationPolicy<'a> {
    /// One current-time snapshot for every certificate and status assessment.
    pub now: u64,
    /// Shared SSI certificate-signature implementation.
    pub certificate_signatures: &'a dyn SignatureVerifier,
    /// Required certificate revocation service.
    pub certificate_status: &'a dyn StatusChecker,
    /// Per-document deployment issuer policy selected independently of the holder.
    pub issuers: &'a dyn RequestIssuerPolicy,
    /// Exact nonempty allowed signature/curve registrations.
    pub device_suites: &'a [Sign1Suite],
    /// Local detached-signature bounds.
    pub device_limits: Sign1Limits,
}

/// Atomic issuer/content/device authentication across actual remote documents.
/// The original request coverage and plaintext owners remain in scope until the
/// one consumer. This is separate from DCQL, administrative credential status,
/// transaction freshness, holder liveness and application acceptance.
pub struct AuthenticatedRemoteDocuments<'a> {
    pub(crate) coverage: &'a OpenedRequestCoverage<'a>,
    pub(crate) transcript: &'a ExpectedRemoteTranscript<'a>,
    pub(crate) records: &'a [AuthenticatedAssociationData<'a>],
    pub(crate) unique_documents: usize,
    pub(crate) evaluated_at: u64,
}
impl Drop for AuthenticatedRemoteDocuments<'_> {
    fn drop(&mut self) {
        self.evaluated_at.zeroize();
    }
}
impl ZeroizeOnDrop for AuthenticatedRemoteDocuments<'_> {}
impl<'a> AuthenticatedRemoteDocuments<'a> {
    /// Borrow exact delivered-request associations and original response coverage.
    #[must_use]
    pub const fn structural(&self) -> &'a OpenedRequestCoverage<'a> {
        self.coverage
    }
    /// Borrow the exact independently retained remote transaction context.
    #[must_use]
    pub const fn transcript(&self) -> &'a ExpectedRemoteTranscript<'a> {
        self.transcript
    }
    /// Count unique actual documents, including opened and plain sources.
    #[must_use]
    pub const fn unique_document_count(&self) -> usize {
        self.unique_documents
    }
    /// Return the one trusted current-time snapshot used for the entire operation.
    #[must_use]
    pub const fn evaluated_at(&self) -> u64 {
        self.evaluated_at
    }
    /// Iterate authenticated associations after all credentials have passed.
    pub fn associations(&self) -> impl Iterator<Item = AuthenticatedRemoteDocumentAssociation<'_>> {
        self.records
            .iter()
            .map(|record| AuthenticatedRemoteDocumentAssociation {
                owner: self,
                record,
            })
    }
}

/// One authenticated source within the scoped remote aggregate owner.
pub struct AuthenticatedRemoteDocumentAssociation<'a> {
    owner: &'a AuthenticatedRemoteDocuments<'a>,
    record: &'a AuthenticatedAssociationData<'a>,
}
impl ZeroizeOnDrop for AuthenticatedRemoteDocumentAssociation<'_> {}
impl<'a> AuthenticatedRemoteDocumentAssociation<'a> {
    /// Borrow the complete atomic remote authentication owner.
    #[must_use]
    pub const fn owner(&self) -> &'a AuthenticatedRemoteDocuments<'a> {
        self.owner
    }
    /// Borrow the original actual document and its retained request association.
    #[must_use]
    pub const fn source(&self) -> &'a UnverifiedDisclosureMatch<'a> {
        self.record.association
    }
    /// Borrow exact authenticated MSO, disclosed digests and device authorizations.
    #[must_use]
    pub const fn content(&self) -> &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext> {
        self.record.content
    }
    /// Return the original request's authenticated issuer-filter assessment.
    #[must_use]
    pub const fn issuer_filter(&self) -> IssuerFilterAssessment {
        self.record.issuer
    }
}
