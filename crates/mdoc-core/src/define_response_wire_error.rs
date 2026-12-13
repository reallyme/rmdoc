// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed response field labels for allocation-free error context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseField {
    /// Root response envelope.
    Response,
    /// Plain returned document.
    Document,
    /// Issuer-signed container.
    IssuerSigned,
    /// Device-signed container.
    DeviceSigned,
    /// Device authentication choice map.
    DeviceAuth,
    /// Response version.
    Version,
    /// Response processing status.
    Status,
    /// Returned document identifier.
    DocType,
    /// Returned document array.
    Documents,
    /// Issuer authentication array envelope.
    IssuerAuth,
    /// Required device namespace component.
    NameSpaces,
    /// Device signature array envelope.
    DeviceSignature,
    /// Device MAC array envelope.
    DeviceMac,
}

/// Fixed response wire/context failures without credential or dependency data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ResponseWireErrorReason {
    /// A required field is absent.
    #[error("missing reader response field: {0:?}")]
    MissingField(ResponseField),
    /// A field requires an untagged map.
    #[error("expected reader response map: {0:?}")]
    ExpectedMap(ResponseField),
    /// A field requires untagged text.
    #[error("expected reader response text: {0:?}")]
    ExpectedText(ResponseField),
    /// A field requires an untagged array; COSE internals remain unverified.
    #[error("expected reader response array: {0:?}")]
    ExpectedArray(ResponseField),
    /// Field labels must be untagged text.
    #[error("expected reader response text label")]
    ExpectedTextKey,
    /// The selected closed schema has no such field.
    #[error("unexpected reader response field in: {0:?}")]
    UnexpectedField(ResponseField),
    /// Status must be one of the supported unsigned processing codes.
    #[error("invalid reader response status")]
    InvalidStatus,
    /// Nonzero processing status forbids all known document-carrier fields.
    #[error("reader error response includes document content")]
    DocumentsWithErrorStatus,
    /// A present plain document array is nonempty.
    #[error("empty reader response documents")]
    EmptyDocuments,
    /// Document count exceeds local work policy.
    #[error("reader response document count exceeded")]
    TooManyDocuments,
    /// Exactly one signature/MAC choice is required.
    #[error("invalid reader device authentication choice")]
    InvalidDeviceAuthChoice,
    /// The draft forbids a qualified element in both signed sources.
    #[error("duplicate reader signed response element")]
    DuplicateSignedElement,
    /// Local ambiguity hardening rejects a returned and unreturned field report.
    #[error("reader returned element also reported as error")]
    ReturnedElementReportedError,
    /// The edition-2 draft ZK response mechanism is not implemented.
    #[error("unsupported reader zero knowledge response")]
    UnsupportedZkDocuments,
    /// The edition-2 draft encrypted response mechanism is not implemented.
    #[error("unsupported reader encrypted documents")]
    UnsupportedEncryptedDocuments,
    /// The response major exceeds supplied engagement context.
    #[error("reader response major exceeds engagement")]
    EngagementMajorExceeded,
    /// The response major exceeds supplied request context.
    #[error("reader response major exceeds request")]
    RequestMajorExceeded,
}
