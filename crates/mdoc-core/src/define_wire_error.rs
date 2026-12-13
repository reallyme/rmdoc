// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed received-wire validation reasons, without input or dependency messages.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum WireErrorReason {
    /// Generic CBOR framing or basic validity failed.
    #[error("malformed reader CBOR model")]
    MalformedCbor,
    /// The explicitly selected ISO encoding rules were violated.
    #[error("reader ISO encoding rule failed")]
    EncodingRule,
    /// Equivalent map keys are not permitted.
    #[error("duplicate reader CBOR map key")]
    DuplicateKey,
    /// A text item does not contain valid UTF-8.
    #[error("invalid reader CBOR text")]
    InvalidText,
    /// Local structural or validation-work budgets were exceeded.
    #[error("reader model resource limit exceeded")]
    ResourceLimit,
    /// The provider could not supply the configured operation contract.
    #[error("reader model provider contract failed")]
    ProviderContract,
}

/// Fixed issuer-item schema and observable semantic failures.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum IssuerItemErrorReason {
    /// The embedded item must be an untagged map.
    #[error("expected reader issuer-item map")]
    ExpectedMap,
    /// Issuer-item keys must be text strings.
    #[error("expected reader issuer-item text key")]
    ExpectedTextKey,
    /// The selected closed schema does not define this field.
    #[error("unexpected reader issuer-item field")]
    UnexpectedField,
    /// The digest ID is required.
    #[error("missing reader issuer-item digest ID")]
    MissingDigestId,
    /// The randomizer is required.
    #[error("missing reader issuer-item randomizer")]
    MissingRandom,
    /// The element identifier is required.
    #[error("missing reader issuer-item element identifier")]
    MissingIdentifier,
    /// The element value is required, including when its value is null.
    #[error("missing reader issuer-item element value")]
    MissingValue,
    /// Digest IDs are untagged unsigned integers.
    #[error("invalid reader issuer-item digest ID type")]
    InvalidDigestId,
    /// A losslessly parsed digest ID is outside the ISO semantic range.
    #[error("reader issuer-item digest ID outside ISO range")]
    DigestIdOutOfRange,
    /// Randomizers are untagged byte strings.
    #[error("invalid reader issuer-item randomizer type")]
    InvalidRandom,
    /// The randomizer violates the minimum observable length.
    #[error("reader issuer-item randomizer too short")]
    RandomTooShort,
    /// Element identifiers are untagged text strings.
    #[error("invalid reader issuer-item identifier type")]
    InvalidIdentifier,
}
