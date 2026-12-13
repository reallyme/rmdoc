// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Public schema labels used only as fixed error context, never received text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MsoField {
    /// Complete embedded MSO map.
    MobileSecurityObject,
    /// MSO version.
    Version,
    /// Digest algorithm selector.
    DigestAlgorithm,
    /// Namespace-qualified digest map.
    ValueDigests,
    /// Device-key container.
    DeviceKeyInfo,
    /// Document-type identifier.
    DocType,
    /// Validity wire component.
    ValidityInfo,
    /// Unverified optional status metadata.
    Status,
    /// Draft identifier-list reference map.
    IdentifierList,
    /// Draft indexed status-list reference map.
    StatusList,
    /// Unverified per-MSO identifier.
    StatusIdentifier,
    /// Unsigned index in an externally authenticated list.
    StatusIndex,
    /// Publication URI whose syntax and destination remain unverified.
    StatusUri,
    /// Optional unverified certificate bytes for a separate status service.
    StatusCertificate,
    /// Unverified signature timestamp.
    Signed,
    /// Unverified validity start.
    ValidFrom,
    /// Unverified validity end.
    ValidUntil,
    /// Unverified expected update.
    ExpectedUpdate,
}

/// Fixed MSO wire/context failures without key material, dates or identifiers.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum MsoErrorReason {
    /// A mandatory field is absent.
    #[error("missing reader MSO field: {0:?}")]
    MissingField(MsoField),
    /// A selected field must be an untagged map.
    #[error("expected reader MSO map: {0:?}")]
    ExpectedMap(MsoField),
    /// A selected field must be untagged text.
    #[error("expected reader MSO text: {0:?}")]
    ExpectedText(MsoField),
    /// A selected field must be an untagged byte string.
    #[error("expected reader MSO bytes: {0:?}")]
    ExpectedBytes(MsoField),
    /// A selected field must be a CBOR unsigned integer.
    #[error("expected reader MSO unsigned integer: {0:?}")]
    ExpectedUnsigned(MsoField),
    /// Field labels must be untagged text.
    #[error("expected reader MSO text label")]
    ExpectedTextKey,
    /// The selected closed schema has no such field.
    #[error("unexpected reader MSO field in: {0:?}")]
    UnexpectedField(MsoField),
    /// A date field must have a tag-zero/text envelope; text remains unverified.
    #[error("expected reader unverified MSO timestamp: {0:?}")]
    ExpectedTimestamp(MsoField),
    /// The exact MSO identifier differs from the caller's expected document type.
    #[error("reader MSO document type mismatch")]
    DocumentTypeMismatch,
}
