// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Reader-owned detached Mac0 reasons without dependency diagnostics or input.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[non_exhaustive]
pub enum Mac0ErrorReason {
    /// Configured byte caps exceed this adapter's reviewed maxima.
    #[error("invalid Mac0 limits")]
    InvalidLimits,
    /// Input CBOR is malformed, truncated, or has trailing bytes.
    #[error("malformed Mac0 CBOR")]
    MalformedCbor,
    /// The selected definite-length, preferred-width profile was violated.
    #[error("nonpreferred Mac0 encoding")]
    NonPreferredEncoding,
    /// A tag other than the selected optional single tag 17 was present.
    #[error("unexpected Mac0 tag")]
    UnexpectedTag,
    /// A structure or field has an invalid type or shape.
    #[error("invalid Mac0 structure")]
    InvalidStructure,
    /// Header labels repeat or conflict between protected/unprotected buckets.
    #[error("duplicate Mac0 header")]
    DuplicateHeader,
    /// The selected profile requires an algorithm in protected headers.
    #[error("missing protected Mac0 algorithm")]
    MissingProtectedAlgorithm,
    /// The exact registration is not supported or not explicitly allowed.
    #[error("unsupported Mac0 algorithm")]
    UnsupportedAlgorithm,
    /// A security-sensitive header was placed in the unprotected bucket.
    #[error("unprotected Mac0 security header")]
    UnprotectedSecurityHeader,
    /// A critical header could not be processed by the selected profile.
    #[error("unsupported critical Mac0 header")]
    UnsupportedCriticalHeader,
    /// The selected operation requires a null encoded payload slot.
    #[error("detached Mac0 payload required")]
    DetachedPayloadRequired,
    /// The tag differs from the exact registered length.
    #[error("invalid Mac0 tag length")]
    InvalidTagLength,
    /// The direct key differs from the exact registered length.
    #[error("invalid Mac0 key length")]
    InvalidKeyLength,
    /// The supplied key is bound to another exact algorithm registration.
    #[error("Mac0 key algorithm mismatch")]
    KeyAlgorithmMismatch,
    /// The supplied message, payload, AAD, or key did not authenticate.
    #[error("Mac0 authentication failed")]
    AuthenticationFailed,
    /// A byte, structural work, or allocation cap was exceeded.
    #[error("Mac0 resource limit exceeded")]
    ResourceLimitExceeded,
    /// The configured crypto provider is unavailable.
    #[error("Mac0 provider unavailable")]
    ProviderUnavailable,
    /// The provider failed without caller-safe diagnostic detail.
    #[error("Mac0 provider failure")]
    BackendFailure,
}

impl From<Mac0ErrorReason> for crate::CryptoError {
    fn from(reason: Mac0ErrorReason) -> Self {
        crate::CryptoErrorReason::Mac0(reason).into()
    }
}
