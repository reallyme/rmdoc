// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed option labels; these contain no received identifiers or addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetrievalField {
    /// Method type code.
    MethodType,
    /// Method version code.
    Version,
    /// NFC command-data limit.
    CommandLimit,
    /// NFC response-data limit.
    ResponseLimit,
    /// Mdoc peripheral-server support.
    PeripheralSupport,
    /// Mdoc central-client support.
    CentralSupport,
    /// Mdoc peripheral service UUID.
    PeripheralUuid,
    /// Mdoc central service UUID.
    CentralUuid,
    /// Optional peripheral address.
    DeviceAddress,
    /// Draft L2CAP PSM hint.
    L2capPsm,
}

/// Allocation-free retrieval-model failures without connection identifiers.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum RetrievalErrorReason {
    /// The edition-2 draft permits each type/version pair only once.
    #[error("duplicate retrieval type and version")]
    DuplicateMethod,
    /// A collection or method must be an untagged array.
    #[error("expected retrieval array")]
    ExpectedArray,
    /// The method collection is nonempty.
    #[error("empty retrieval methods")]
    EmptyMethods,
    /// The collection exceeds local count policy.
    #[error("retrieval method count exceeded")]
    TooManyMethods,
    /// Each method has exactly type, version and options.
    #[error("invalid retrieval method arity")]
    MethodArity,
    /// Known options must be an untagged map.
    #[error("expected retrieval options map")]
    ExpectedMap,
    /// Known option labels must be unsigned integers.
    #[error("expected retrieval unsigned option label")]
    ExpectedUnsignedLabel,
    /// A field must be an untagged unsigned integer.
    #[error("expected retrieval unsigned value: {0:?}")]
    ExpectedUnsigned(RetrievalField),
    /// A field must be a CBOR boolean.
    #[error("expected retrieval boolean: {0:?}")]
    ExpectedBoolean(RetrievalField),
    /// A field must be an untagged byte string.
    #[error("expected retrieval byte string: {0:?}")]
    ExpectedBytes(RetrievalField),
    /// A required option is absent.
    #[error("missing retrieval option: {0:?}")]
    MissingOption(RetrievalField),
    /// Neither pinned known-option schema permits this label.
    #[error("unexpected retrieval option")]
    UnexpectedOption,
    /// NFC command data must fit the supported short/extended APDU range.
    #[error("invalid retrieval NFC command limit")]
    InvalidCommandLimit,
    /// NFC response data must fit the supported short/extended APDU range.
    #[error("invalid retrieval NFC response limit")]
    InvalidResponseLimit,
    /// UUID must have 16 bytes and RFC 4122 variant 1.
    #[error("invalid retrieval BLE UUID: {0:?}")]
    InvalidUuid(RetrievalField),
    /// UUID presence must agree with the corresponding mdoc support flag.
    #[error("retrieval BLE UUID and support disagree: {0:?}")]
    UuidModeMismatch(RetrievalField),
    /// A device address requires mdoc peripheral-server support.
    #[error("retrieval BLE address without peripheral support")]
    AddressModeMismatch,
    /// LE address data is six address octets followed by one type octet.
    #[error("invalid retrieval BLE address length")]
    InvalidAddressLength,
    /// LE address type is public or random.
    #[error("invalid retrieval BLE address type")]
    InvalidAddressType,
}
