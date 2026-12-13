// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DeviceAuthenticationKind, EncodedDeviceRequest, ReaderError, ResponseStatus,
    ReturnedDisclosure, SessionStatusKind, UnverifiedDisclosureMatch,
};
use mdoc_proximity::{AuthenticatedReaderRequest, SessionError};
use mdoc_trust::{IssuerTrustError, SsiIssuerTrustContext};
use mdoc_verifier::{ProximityDocumentVerification, SsiMsoContentBindings, VerificationError};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

/// Original request to deliver in the active session.
pub enum ReaderRequest<'a> {
    /// An encoded request with no reader authentication attached.
    Unsigned(&'a EncodedDeviceRequest<'a>),
    /// A signed request prepared by the active reader session.
    Authenticated(&'a AuthenticatedReaderRequest<'a>),
}

impl<'a> ReaderRequest<'a> {
    pub(crate) const fn encoding(&self) -> &'a EncodedDeviceRequest<'a> {
        match self {
            Self::Unsigned(request) => request,
            Self::Authenticated(request) => request.request(),
        }
    }
}

/// Verification policy and optional session key for the selected document.
pub struct ExchangeVerification<'a, K> {
    /// Trust and device-signature requirements.
    pub document: ProximityDocumentVerification<'a>,
    /// Actual reader key pair, required when the mdoc device returns DeviceMac.
    pub reader_key: Option<&'a K>,
}

/// Result of a successfully processed single-document request.
pub enum VerifiedResponse<T> {
    /// The application projection was computed from an authenticated document.
    Document(T),
    /// The peer did not deliver a document. This establishes no claim value.
    NoDocument,
}

/// An authenticated document tied to the request actually sent by this operation.
/// Borrows the exact document and retains the issuer and device verification results.
/// Business policy and holder liveness remain separate.
/// Disclosures cannot escape the verified document's protected owner:
/// ```compile_fail
/// use mdoc_core::ReturnedDisclosure;
/// use mdoc_reader::VerifiedDocument;
/// fn invalid(document: VerifiedDocument<'_>) -> Option<ReturnedDisclosure<'static>> {
///     document.disclosures().next()
/// }
/// ```
pub struct VerifiedDocument<'a> {
    pub(crate) content: &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext>,
    pub(crate) disclosures: &'a UnverifiedDisclosureMatch<'a>,
    pub(crate) mechanism: DeviceAuthenticationKind,
}

impl ZeroizeOnDrop for VerifiedDocument<'_> {}

impl<'a> VerifiedDocument<'a> {
    /// Borrow the verified original document, issuer and key authorization evidence.
    #[must_use]
    pub const fn content(&self) -> &'a SsiMsoContentBindings<'a, SsiIssuerTrustContext> {
        self.content
    }

    /// Return the successfully verified device authentication mechanism.
    #[must_use]
    pub const fn device_authentication(&self) -> DeviceAuthenticationKind {
        self.mechanism
    }

    /// Count requested elements without an authenticated direct or alternative disclosure.
    #[must_use]
    pub const fn undisclosed_element_count(&self) -> usize {
        self.disclosures.uncovered_element_count()
    }

    /// Iterate verified values selected by the original request's matching rules.
    pub fn disclosures(&self) -> impl Iterator<Item = ReturnedDisclosure<'_>> {
        self.disclosures
            .disclosures()
            .filter(ReturnedDisclosure::used)
    }
}

impl core::fmt::Debug for VerifiedDocument<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifiedDocument(REDACTED)")
    }
}

/// Typed failures before a verified application projection can be delivered.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ExchangeError {
    /// Request or response could not be exchanged through the active session.
    #[error("reader session failed: {0}")]
    Session(#[from] SessionError),
    /// A bounded wire or disclosure model failed.
    #[error("reader wire model failed: {0}")]
    Wire(#[from] ReaderError),
    /// Issuer, signed field or device verification failed.
    #[error("reader authentication failed: {0}")]
    Verification(#[from] VerificationError),
    /// Trusted presentation time or configured issuer-status policy is unavailable.
    #[error("reader issuer provisioning failed: {0}")]
    IssuerProvisioning(#[from] IssuerTrustError),
    /// This operation requires one plain request without aggregate or issuer-filter policy.
    #[error("reader request does not match the single plain-document operation")]
    UnsupportedRequest,
    /// The request and current engagement select different encoding profiles.
    #[error("reader request encoding profile differs from the active session")]
    SessionProfileMismatch,
    /// Accepted batch evidence belongs to a different actual request/response/session.
    #[error("batch evidence differs from the completed reader exchange")]
    DeliveryContextMismatch,
    /// A response returned more than one possible document for this request.
    #[error("single-document request received more than one document")]
    AmbiguousResponse,
    /// The session ended without a DeviceResponse.
    #[error("reader received no device response")]
    NoResponse,
    /// Peer session status reports a failure; it is unauthenticated control metadata.
    #[error("peer reported a session failure: {0:?}")]
    PeerSessionFailure(SessionStatusKind),
    /// The mdoc device returned a non-success DeviceResponse status.
    #[error("mdoc device reported processing status {0:?}")]
    HolderStatus(ResponseStatus),
}
