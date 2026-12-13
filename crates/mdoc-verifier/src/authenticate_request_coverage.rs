// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthenticatedCoverageErrorReason as Reason, AuthenticatedRequestCoverage,
    OpenedRequestCoverage, RequestAuthenticationPolicy, RequestCoverageDisposition,
    VerificationError, with_authenticated_request_documents,
};
use mdoc_core::EncodedProximityTranscript;
use mdoc_crypto::{
    DetachedMac0Provider, DetachedSign1Provider, HkdfSha256Provider, Mac256Key,
    P256KeyAgreementProvider, Sha2DigestProvider,
};

/// Authenticate every actual document needed by complete request coverage.
/// `coverage` also supports plain-only responses with zero opened groups.
/// Every opening must use this actual proximity transcript. The caller must
/// supply coverage of the request actually sent in that session.
///
/// Protected inputs, issuer decisions, MSO views and content owners are staged
/// separately and remain alive until one final scoped consumer. No verified
/// result is published if any later signature, MAC, status or filter fails.
/// Each unique source is authenticated once; explicit association reuse cannot
/// create evidence of a second credential. Application/mDL age acceptance,
/// holder consent, size-hint rejection and network delivery remain separate.
///
/// # Errors
/// Return precise typed coverage, source, issuer, content, device or allocation failures.
pub fn with_authenticated_request_coverage<P, R>(
    coverage: &OpenedRequestCoverage<'_>,
    transcript: &EncodedProximityTranscript<'_>,
    provider: &P,
    policy: RequestAuthenticationPolicy<'_, P::KeyPair>,
    consume: impl for<'a> FnOnce(AuthenticatedRequestCoverage<'a>) -> R,
) -> Result<R, VerificationError>
where
    P: P256KeyAgreementProvider
        + Sha2DigestProvider
        + HkdfSha256Provider
        + DetachedSign1Provider
        + DetachedMac0Provider<Key = Mac256Key>,
{
    if !matches!(
        coverage.coverage().disposition(),
        RequestCoverageDisposition::Covered | RequestCoverageDisposition::PendingIssuerFilters
    ) {
        return Err(Reason::CoverageIncomplete.into());
    }
    with_authenticated_request_documents(coverage, transcript, provider, policy, |documents| {
        consume(AuthenticatedRequestCoverage {
            coverage: documents.coverage,
            transcript: documents.transcript,
            records: documents.records,
            unique_documents: documents.unique_documents,
        })
    })
}
