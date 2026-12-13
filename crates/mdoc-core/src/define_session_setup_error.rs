// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed session-setup wire/binding reasons without key or ciphertext data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum SessionSetupErrorReason {
    /// Establishment requires an untagged map.
    #[error("expected session establishment map")]
    ExpectedMap,
    /// Establishment labels must be text.
    #[error("expected session establishment text label")]
    ExpectedTextKey,
    /// The 2021 map is closed.
    #[error("unexpected session establishment field")]
    UnexpectedField,
    /// The reader-key field is mandatory.
    #[error("missing session establishment reader key")]
    MissingReaderKey,
    /// The ciphertext field is mandatory.
    #[error("missing session establishment data")]
    MissingData,
    /// Ciphertext must be an untagged byte string.
    #[error("invalid session establishment data")]
    InvalidData,
    /// The embedded unverified reader key must have a map envelope.
    #[error("expected session reader key map")]
    ExpectedReaderKeyMap,
    /// The raw transcript is an untagged array.
    #[error("expected proximity transcript array")]
    ExpectedTranscriptArray,
    /// A proximity transcript contains exactly three entries.
    #[error("invalid proximity transcript arity")]
    TranscriptArity,
    /// Null engagement is for other flows, outside this proximity boundary.
    #[error("unsupported null proximity engagement")]
    UnsupportedNullEngagement,
    /// Null reader key is for other flows, outside this proximity boundary.
    #[error("unsupported null proximity reader key")]
    UnsupportedNullReaderKey,
    /// Remote transcript arity or fields differ from the selected presentation contract.
    #[error("invalid remote presentation transcript")]
    RemoteTranscriptShape,
    /// Actual objects were parsed for different explicit encoding profiles.
    #[error("session setup profile mismatch")]
    ProfileMismatch,
    /// Actual acquisition methods disagree.
    #[error("session setup acquisition method mismatch")]
    MethodMismatch,
    /// Received complete wrapped bytes differ from locally constructed bytes.
    #[error("session transcript bytes mismatch")]
    TranscriptMismatch,
    /// The complete establishment key wrapper differs from the actual local key.
    #[error("session establishment reader key mismatch")]
    ReaderKeyMismatch,
    /// Shared encoder cannot fit the selected output ceiling.
    #[error("session transcript output exceeds limit")]
    OutputTooLarge,
}
