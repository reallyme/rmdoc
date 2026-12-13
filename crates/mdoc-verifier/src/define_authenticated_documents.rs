// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_authenticated_coverage::AuthenticatedAssociationData;
use crate::{IssuerFilterAssessment, OpenedRequestCoverage, SsiMsoContentBindings};
use mdoc_core::{DeviceAuthenticationKind, EncodedProximityTranscript, UnverifiedDisclosureMatch};
use mdoc_trust::SsiIssuerTrustContext;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Scoped issuer/content/device authentication of actual response associations.
/// Field disclosure can be incomplete. Request coverage, the credential subject's
/// current age, holder consent, delivery and legal acceptance require
/// additional evidence.
/// Every document has passed verification before the consumer sees any receipt.
///
/// Evidence cannot escape the protected verification arenas:
/// ```compile_fail
/// use mdoc_core::EncodedProximityTranscript;
/// use mdoc_crypto::{P256KeyAgreementProvider, ReallyMeCrypto};
/// use mdoc_verifier::{
///     OpenedRequestCoverage, RequestAuthenticationPolicy, with_authenticated_request_documents,
/// };
/// fn invalid(
///     coverage: &OpenedRequestCoverage<'_>,
///     transcript: &EncodedProximityTranscript<'_>,
///     policy: RequestAuthenticationPolicy<
///         '_,
///         <ReallyMeCrypto as P256KeyAgreementProvider>::KeyPair,
///     >,
/// ) {
///     let _escaped = with_authenticated_request_documents(
///         coverage,
///         transcript,
///         &ReallyMeCrypto,
///         policy,
///         |proof| proof,
///     );
/// }
/// ```
pub struct AuthenticatedRequestDocuments<'a> {
    pub(crate) coverage: &'a OpenedRequestCoverage<'a>,
    pub(crate) transcript: &'a EncodedProximityTranscript<'a>,
    pub(crate) records: &'a [AuthenticatedAssociationData<'a>],
    pub(crate) unique_documents: usize,
    pub(crate) evaluated_at: u64,
}
impl Drop for AuthenticatedRequestDocuments<'_> {
    fn drop(&mut self) {
        self.evaluated_at.zeroize();
    }
}
impl ZeroizeOnDrop for AuthenticatedRequestDocuments<'_> {}
impl<'a> AuthenticatedRequestDocuments<'a> {
    /// Borrow original structural results; an uncovered field stays uncovered.
    #[must_use]
    pub const fn structural(&self) -> &'a OpenedRequestCoverage<'a> {
        self.coverage
    }
    /// Borrow the actual session used for every signature or MAC.
    #[must_use]
    pub const fn transcript(&self) -> &'a EncodedProximityTranscript<'a> {
        self.transcript
    }
    /// Return the single trusted timestamp used for issuer and certificate status.
    #[must_use]
    pub const fn evaluated_at(&self) -> u64 {
        self.evaluated_at
    }
    /// Count unique received document sources across the selected associations.
    #[must_use]
    pub const fn unique_document_count(&self) -> usize {
        self.unique_documents
    }
    /// Iterate authenticated associations in the original supplied order.
    pub fn associations(&self) -> impl Iterator<Item = AuthenticatedDocumentAssociation<'_>> {
        self.records
            .iter()
            .map(|record| AuthenticatedDocumentAssociation {
                owner: self,
                record,
            })
    }
}
impl core::fmt::Debug for AuthenticatedRequestDocuments<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthenticatedRequestDocuments(REDACTED)")
    }
}

/// One authenticated actual source and its original request association.
/// This is evidence for typed policy composition, never a coverage success flag.
/// The association and its contents retain their actual aggregate owner:
/// ```compile_fail
/// use mdoc_trust::SsiIssuerTrustContext;
/// use mdoc_verifier::{AuthenticatedDocumentAssociation, SsiMsoContentBindings};
/// fn invalid<'a>(
///     proof: AuthenticatedDocumentAssociation<'_>,
/// ) -> &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext> {
///     proof.content()
/// }
/// ```
pub struct AuthenticatedDocumentAssociation<'a> {
    owner: &'a AuthenticatedRequestDocuments<'a>,
    record: &'a AuthenticatedAssociationData<'a>,
}
impl ZeroizeOnDrop for AuthenticatedDocumentAssociation<'_> {}
impl<'a> AuthenticatedDocumentAssociation<'a> {
    /// Borrow the actual atomic document-authentication owner.
    #[must_use]
    pub const fn owner(&self) -> &'a AuthenticatedRequestDocuments<'a> {
        self.owner
    }
    /// Borrow the exact original request/document association.
    #[must_use]
    pub const fn source(&self) -> &'a UnverifiedDisclosureMatch<'a> {
        self.record.association
    }
    /// Borrow the verified issuer, exact MSO, digests and device-grant bindings.
    #[must_use]
    pub const fn content(&self) -> &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext> {
        self.record.content
    }
    /// Return the device mechanism verified under this actual session.
    #[must_use]
    pub const fn device_authentication(&self) -> DeviceAuthenticationKind {
        self.record.mechanism
    }
    /// Return the result of this association's original issuer AKI filter.
    #[must_use]
    pub const fn issuer_filter(&self) -> IssuerFilterAssessment {
        self.record.issuer
    }
}
impl core::fmt::Debug for AuthenticatedDocumentAssociation<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthenticatedDocumentAssociation(REDACTED)")
    }
}
