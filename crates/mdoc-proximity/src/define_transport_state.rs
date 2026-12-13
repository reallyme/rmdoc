// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

/// ISO key/nonce direction; no role strings are accepted from untrusted messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderCipherDirection {
    /// Reader request encryption with SKReader and the reader IV identifier.
    Request,
    /// Device response decryption with SKDevice and the device IV identifier.
    Response,
}
/// Non-sensitive terminal disposition. Closure never retains session key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherCloseReason {
    /// Explicit cancellation/termination by the owning reader.
    LocalTermination,
    /// Cryptographic authentication, encryption or nonce preparation failed.
    CryptoFailure,
    /// The provider returned an impossible algorithm/length result.
    ProviderContract,
    /// Malformed/truncated/oversized operation input ended the cipher.
    InvalidMessage,
    /// Both directions finished, or an exhausted direction was used again.
    CounterExhausted,
    /// Control left an operation before it could restore protected material.
    Interrupted,
}
/// Cipher availability, separate from protocol establishment and document trust.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderCipherState {
    /// Both directions have an available next counter.
    Ready,
    /// Requests exhausted; responses may still complete with their own counters.
    RequestsExhausted,
    /// Responses exhausted; requests still have independent counters.
    ResponsesExhausted,
    /// Keys were destroyed and no further cryptographic operation is permitted.
    Closed(CipherCloseReason),
}
