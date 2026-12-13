// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed value-digest failures without fingerprints, identifiers or provider text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ValueDigestsErrorReason {
    /// Only the exact ISO SHA-2 identifiers are supported.
    #[error("unsupported reader MSO digest algorithm")]
    UnsupportedAlgorithm,
    /// ValueDigests is an untagged map.
    #[error("expected reader MSO value digest map")]
    ExpectedMap,
    /// A present map contains at least one namespace.
    #[error("empty reader MSO value digest map")]
    EmptyNamespaces,
    /// Namespace keys are untagged text.
    #[error("expected reader MSO digest namespace text")]
    ExpectedNamespaceText,
    /// Namespace values are untagged digest-ID maps.
    #[error("expected reader MSO namespace digest map")]
    ExpectedDigestMap,
    /// Namespace digest maps are nonempty.
    #[error("empty reader MSO namespace digest map")]
    EmptyDigestMap,
    /// Digest IDs are untagged unsigned integers.
    #[error("invalid reader MSO digest ID type")]
    InvalidDigestId,
    /// ISO digest IDs are smaller than 2^31.
    #[error("reader MSO digest ID outside ISO range")]
    DigestIdOutOfRange,
    /// Fingerprints are untagged byte strings.
    #[error("invalid reader MSO digest value type")]
    InvalidDigestValue,
    /// A fingerprint has the selected algorithm's exact length.
    #[error("invalid reader MSO digest value length")]
    InvalidDigestLength,
    /// Namespace count exceeds local work policy.
    #[error("reader MSO digest namespace count exceeded")]
    TooManyNamespaces,
    /// Namespace-local digest count exceeds local work policy.
    #[error("reader MSO namespace digest count exceeded")]
    TooManyDigests,
    /// Aggregate digest count exceeds local work policy.
    #[error("reader MSO aggregate digest count exceeded")]
    TooManyTotalDigests,
}
