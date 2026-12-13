// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::DeviceAuthenticationErrorReason;
use crate::EngagementErrorReason;
use crate::MsoErrorReason;
use crate::ReaderAuthenticationErrorReason;
use crate::RequestEncodingErrorReason;
use crate::ResponseErrorReason;
use crate::ResponseWireErrorReason;
use crate::RetrievalErrorReason;
use crate::SessionSetupErrorReason;
use thiserror::Error;

use crate::{
    DeviceKeyInfoErrorReason, DeviceNamespacesErrorReason, ElementAlternativesErrorReason,
    HandoverErrorReason, IssuerItemErrorReason, IssuerNamespacesErrorReason,
    KeyAuthorizationErrorReason, RequestErrorReason, RequestPlanErrorReason,
    SessionWireErrorReason, Tag24ErrorReason, ValueDigestsErrorReason, VersionErrorReason,
    WireErrorReason,
};

/// Stable, non-sensitive reasons for reader input-boundary failures.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ErrorReason {
    /// Draft document response-encryption framing or request binding failed.
    #[error("reader document encryption failed: {0}")]
    DocumentEncryption(crate::DocumentEncryptionErrorReason),
    /// Unverified per-document disclosure association or coverage failed.
    #[error("reader disclosure matching failed: {0}")]
    DisclosureMatch(crate::DisclosureMatchErrorReason),
    /// Optional request metadata failed its domain or generation boundary.
    #[error("reader request information failed: {0}")]
    RequestInfo(crate::RequestInfoErrorReason),
    /// Reader-authentication payload binding or output policy failed.
    #[error("reader authentication input failed: {0}")]
    ReaderAuthentication(ReaderAuthenticationErrorReason),
    /// A typed request could not be encoded within its explicit output budget.
    #[error("reader request encoding failed: {0}")]
    RequestEncoding(RequestEncodingErrorReason),
    /// Proximity transcript, reader-key or establishment wire/binding failed.
    #[error("reader session setup failed: {0}")]
    SessionSetup(SessionSetupErrorReason),
    /// Engagement, QR or actual proximity-context association failed.
    #[error("reader engagement failed: {0}")]
    Engagement(EngagementErrorReason),
    /// Retrieval method/options failed their ISO wire or local resource rules.
    #[error("reader retrieval failed: {0}")]
    Retrieval(RetrievalErrorReason),
    /// The input exceeds the selected local byte limit.
    #[error("reader input exceeds its byte limit")]
    InputTooLarge,
    /// Storage could not be reserved without an infallible allocation.
    #[error("reader input allocation failed")]
    AllocationFailed,
    /// A byte length or offset could not be represented.
    #[error("reader byte length overflow")]
    LengthOverflow,
    /// A requested range is outside its owning input buffer.
    #[error("invalid reader byte range")]
    InvalidByteRange,
    /// A value violates this boundary's unpadded canonical base64url profile.
    #[error("invalid reader base64url input")]
    InvalidBase64Url,
    /// The reader requires an identifier containing at least one UTF-8 byte.
    #[error("empty reader identifier")]
    EmptyIdentifier,
    /// An identifier exceeds the reader's local UTF-8 byte limit.
    #[error("reader identifier exceeds its byte limit")]
    IdentifierTooLong,
    /// A version lexical, local-limit or major-compatibility boundary failed.
    #[error("reader version failed: {0}")]
    Version(VersionErrorReason),
    /// The reader's disclosure-selection structure or local resource policy failed.
    #[error("reader request failed: {0}")]
    Request(RequestErrorReason),
    /// The reader's ordered document plan or draft use-case structure failed.
    #[error("reader request plan failed: {0}")]
    RequestPlan(RequestPlanErrorReason),
    /// A draft alternative-element request failed shape or binding checks.
    #[error("reader element alternatives failed: {0}")]
    ElementAlternatives(ElementAlternativesErrorReason),
    /// The reader's tag-24 framing or selected wrapper-header policy failed.
    #[error("reader CBOR wrapper failed: {0}")]
    Tag24(Tag24ErrorReason),
    /// A received model failed generic validity or the selected ISO encoding policy.
    #[error("reader wire model failed: {0}")]
    Wire(WireErrorReason),
    /// An issuer-signed item failed its schema or observable semantic rules.
    #[error("reader issuer item failed: {0}")]
    IssuerItem(IssuerItemErrorReason),
    /// An issuer namespace failed collection, semantic-range or ambiguity checks.
    #[error("reader issuer namespaces failed: {0}")]
    IssuerNamespaces(IssuerNamespacesErrorReason),
    /// A device namespace component failed schema or local resource checks.
    #[error("reader device namespaces failed: {0}")]
    DeviceNamespaces(DeviceNamespacesErrorReason),
    /// A key authorization policy failed parsing or device-element coverage.
    #[error("reader key authorizations failed: {0}")]
    KeyAuthorization(KeyAuthorizationErrorReason),
    /// An unverified device-key container or key metadata failed ISO shape policy.
    #[error("reader device key info failed: {0}")]
    DeviceKeyInfo(DeviceKeyInfoErrorReason),
    /// An MSO wire envelope or explicit document/version context check failed.
    #[error("reader MSO failed: {0}")]
    Mso(MsoErrorReason),
    /// A peer response data-handling error collection failed its wire boundary.
    #[error("reader response error collection failed: {0}")]
    ResponseErrors(ResponseErrorReason),
    /// A response/plain-document envelope or version-context check failed.
    #[error("reader response wire failed: {0}")]
    ResponseWire(ResponseWireErrorReason),
    /// A received MSO value-digest component failed schema or semantic policy.
    #[error("reader MSO value digests failed: {0}")]
    ValueDigests(ValueDigestsErrorReason),
    /// Expected device-authentication payload construction failed its boundary.
    #[error("reader device authentication input failed: {0}")]
    DeviceAuthentication(DeviceAuthenticationErrorReason),
    /// A proximity SessionData structure failed schema or field relationships.
    #[error("reader session wire failed: {0}")]
    SessionWire(SessionWireErrorReason),
    /// Proximity handover encoding, acquisition or captured bytes failed checks.
    #[error("reader handover failed: {0}")]
    Handover(HandoverErrorReason),
}

impl From<crate::RequestInfoErrorReason> for ReaderError {
    fn from(reason: crate::RequestInfoErrorReason) -> Self {
        ErrorReason::RequestInfo(reason).into()
    }
}

/// Allocation-free reader error containing no input bytes or dependency text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct ReaderError {
    reason: ErrorReason,
}

impl ReaderError {
    /// Construct an error from a stable domain reason.
    #[must_use]
    pub const fn new(reason: ErrorReason) -> Self {
        Self { reason }
    }

    /// Return the stable reason without formatting diagnostic text.
    #[must_use]
    pub const fn reason(self) -> ErrorReason {
        self.reason
    }
}

impl From<ErrorReason> for ReaderError {
    fn from(reason: ErrorReason) -> Self {
        Self::new(reason)
    }
}

impl From<RequestEncodingErrorReason> for ReaderError {
    fn from(reason: RequestEncodingErrorReason) -> Self {
        ErrorReason::RequestEncoding(reason).into()
    }
}

impl From<VersionErrorReason> for ReaderError {
    fn from(reason: VersionErrorReason) -> Self {
        ErrorReason::Version(reason).into()
    }
}

impl From<RequestErrorReason> for ReaderError {
    fn from(reason: RequestErrorReason) -> Self {
        ErrorReason::Request(reason).into()
    }
}

impl From<RequestPlanErrorReason> for ReaderError {
    fn from(reason: RequestPlanErrorReason) -> Self {
        ErrorReason::RequestPlan(reason).into()
    }
}

impl From<ElementAlternativesErrorReason> for ReaderError {
    fn from(reason: ElementAlternativesErrorReason) -> Self {
        ErrorReason::ElementAlternatives(reason).into()
    }
}

impl From<Tag24ErrorReason> for ReaderError {
    fn from(reason: Tag24ErrorReason) -> Self {
        ErrorReason::Tag24(reason).into()
    }
}

impl From<WireErrorReason> for ReaderError {
    fn from(reason: WireErrorReason) -> Self {
        ErrorReason::Wire(reason).into()
    }
}

impl From<IssuerItemErrorReason> for ReaderError {
    fn from(reason: IssuerItemErrorReason) -> Self {
        ErrorReason::IssuerItem(reason).into()
    }
}

impl From<IssuerNamespacesErrorReason> for ReaderError {
    fn from(reason: IssuerNamespacesErrorReason) -> Self {
        ErrorReason::IssuerNamespaces(reason).into()
    }
}

impl From<DeviceNamespacesErrorReason> for ReaderError {
    fn from(reason: DeviceNamespacesErrorReason) -> Self {
        ErrorReason::DeviceNamespaces(reason).into()
    }
}

impl From<KeyAuthorizationErrorReason> for ReaderError {
    fn from(reason: KeyAuthorizationErrorReason) -> Self {
        ErrorReason::KeyAuthorization(reason).into()
    }
}

impl From<ValueDigestsErrorReason> for ReaderError {
    fn from(reason: ValueDigestsErrorReason) -> Self {
        ErrorReason::ValueDigests(reason).into()
    }
}

impl From<SessionWireErrorReason> for ReaderError {
    fn from(reason: SessionWireErrorReason) -> Self {
        ErrorReason::SessionWire(reason).into()
    }
}

impl From<HandoverErrorReason> for ReaderError {
    fn from(reason: HandoverErrorReason) -> Self {
        ErrorReason::Handover(reason).into()
    }
}

impl From<DeviceKeyInfoErrorReason> for ReaderError {
    fn from(reason: DeviceKeyInfoErrorReason) -> Self {
        ErrorReason::DeviceKeyInfo(reason).into()
    }
}

impl From<MsoErrorReason> for ReaderError {
    fn from(reason: MsoErrorReason) -> Self {
        ErrorReason::Mso(reason).into()
    }
}

impl From<ResponseErrorReason> for ReaderError {
    fn from(reason: ResponseErrorReason) -> Self {
        ErrorReason::ResponseErrors(reason).into()
    }
}

impl From<ResponseWireErrorReason> for ReaderError {
    fn from(reason: ResponseWireErrorReason) -> Self {
        ErrorReason::ResponseWire(reason).into()
    }
}

impl From<RetrievalErrorReason> for ReaderError {
    fn from(reason: RetrievalErrorReason) -> Self {
        ErrorReason::Retrieval(reason).into()
    }
}

impl From<EngagementErrorReason> for ReaderError {
    fn from(reason: EngagementErrorReason) -> Self {
        ErrorReason::Engagement(reason).into()
    }
}

impl From<SessionSetupErrorReason> for ReaderError {
    fn from(reason: SessionSetupErrorReason) -> Self {
        ErrorReason::SessionSetup(reason).into()
    }
}

impl From<DeviceAuthenticationErrorReason> for ReaderError {
    fn from(reason: DeviceAuthenticationErrorReason) -> Self {
        ErrorReason::DeviceAuthentication(reason).into()
    }
}

impl From<ReaderAuthenticationErrorReason> for ReaderError {
    fn from(reason: ReaderAuthenticationErrorReason) -> Self {
        ErrorReason::ReaderAuthentication(reason).into()
    }
}

impl From<crate::DisclosureMatchErrorReason> for ReaderError {
    fn from(reason: crate::DisclosureMatchErrorReason) -> Self {
        ErrorReason::DisclosureMatch(reason).into()
    }
}
