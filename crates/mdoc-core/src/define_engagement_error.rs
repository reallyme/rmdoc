// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed engagement field labels for non-sensitive error context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngagementField {
    /// Complete device engagement.
    DeviceEngagement,
    /// Protocol version.
    Version,
    /// Security tuple.
    Security,
    /// Embedded unverified COSE key map.
    DeviceKey,
    /// Legacy server retrieval methods.
    ServerMethods,
    /// Legacy WebAPI triple.
    WebApi,
    /// Legacy OIDC triple.
    Oidc,
    /// Legacy server issuer URL, never followed by this reader.
    IssuerUrl,
    /// Legacy server token, never used by this reader.
    ServerToken,
    /// Draft opaque origin information array.
    OriginInfos,
    /// Draft capability map.
    Capabilities,
    /// Handover session-establishment support.
    HandoverSessionEstablishmentSupport,
    /// ReaderAuthAll support.
    ReaderAuthAllSupport,
    /// Extended request support.
    ExtendedRequestSupport,
}
/// Fixed engagement/QR/acquisition failures without raw keys or bearer metadata.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum EngagementErrorReason {
    /// A required field is absent.
    #[error("missing engagement field: {0:?}")]
    MissingField(EngagementField),
    /// Known fields require untagged maps.
    #[error("expected engagement map: {0:?}")]
    ExpectedMap(EngagementField),
    /// Known fields require untagged arrays.
    #[error("expected engagement array: {0:?}")]
    ExpectedArray(EngagementField),
    /// Known text fields require untagged text.
    #[error("expected engagement text: {0:?}")]
    ExpectedText(EngagementField),
    /// Root/capability keys use full-range CBOR integers.
    #[error("expected engagement integer label")]
    ExpectedIntegerLabel,
    /// Cipher-suite identifiers use full-range CBOR integers.
    #[error("expected engagement integer suite")]
    ExpectedIntegerSuite,
    /// Security is exactly a suite identifier and device-key bytes.
    #[error("invalid engagement security arity")]
    SecurityArity,
    /// Legacy server labels must be text.
    #[error("expected engagement server text label")]
    ExpectedServerTextLabel,
    /// The legacy server map requires at least one recognized method.
    #[error("empty engagement server methods")]
    EmptyServerMethods,
    /// Legacy server method maps have a closed schema.
    #[error("unexpected engagement server field")]
    UnexpectedServerField,
    /// Legacy server methods consist of exactly version, issuer URL and token.
    #[error("invalid engagement server method arity")]
    ServerMethodArity,
    /// The 2021 legacy server profile defines version one only.
    #[error("unsupported engagement server method version")]
    UnsupportedServerVersion,
    /// Origin count exceeds local work policy.
    #[error("engagement origin count exceeded")]
    TooManyOrigins,
    /// Known capabilities require booleans.
    #[error("expected engagement capability boolean: {0:?}")]
    ExpectedBoolean(EngagementField),
    /// Handover and ReaderAuthAll support flags can only be true when present.
    #[error("engagement capability must be true: {0:?}")]
    FalseCapability(EngagementField),
    /// Capabilities requires the OriginInfos field, even when its array is empty.
    #[error("engagement capabilities without origins")]
    CapabilitiesWithoutOrigins,
    /// Known minor versions disagree with their defined extension fields.
    #[error("engagement version and fields disagree")]
    VersionFieldsMismatch,
    /// QR engagement must advertise at least one retrieval method.
    #[error("QR engagement requires retrieval methods")]
    QrMethodsRequired,
    /// NFC engagement uses alternative carriers and forbids retrieval methods here.
    #[error("NFC engagement includes retrieval methods")]
    NfcMethodsForbidden,
    /// QR content must use the mdoc URI scheme.
    #[error("invalid engagement QR scheme")]
    InvalidQrScheme,
}
