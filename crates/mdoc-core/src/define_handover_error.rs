// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed proximity-handover failures without captured messages or dependency text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum HandoverErrorReason {
    /// This proximity boundary accepts QR null or an NFC array only.
    #[error("invalid reader proximity handover shape")]
    InvalidShape,
    /// NFC handover contains exactly two entries.
    #[error("invalid reader NFC handover arity")]
    InvalidArrayLength,
    /// NFC select/request entries require untagged byte strings or permitted null.
    #[error("invalid reader NFC handover message type")]
    InvalidMessageType,
    /// Local capture policy excludes empty NFC messages.
    #[error("empty reader NFC handover message")]
    EmptyMessage,
    /// A captured message exceeds the explicit local byte cap.
    #[error("reader NFC handover message limit exceeded")]
    MessageTooLarge,
    /// Received structure does not match the actual acquisition method.
    #[error("reader proximity handover method mismatch")]
    MethodMismatch,
    /// Received NFC contents differ from the exact locally captured messages.
    #[error("reader proximity handover capture mismatch")]
    CaptureMismatch,
    /// Encoded output exceeds the caller's lowered resource cap.
    #[error("reader proximity handover output limit exceeded")]
    OutputTooLarge,
}
