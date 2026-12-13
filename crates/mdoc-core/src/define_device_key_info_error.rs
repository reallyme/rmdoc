// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed ISO device-key container failures, without key material or metadata.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DeviceKeyInfoErrorReason {
    /// DeviceKeyInfo is an untagged map.
    #[error("expected reader device key info map")]
    ExpectedMap,
    /// Container field labels are untagged text.
    #[error("expected reader device key info text field")]
    ExpectedTextKey,
    /// The selected closed schema has no such field.
    #[error("unexpected reader device key info field")]
    UnexpectedField,
    /// The mandatory key field is absent.
    #[error("missing reader device key")]
    MissingDeviceKey,
    /// The opaque key field must have an untagged map envelope.
    #[error("expected reader unverified device key map")]
    ExpectedDeviceKeyMap,
    /// Present key metadata is an untagged map.
    #[error("expected reader key metadata map")]
    ExpectedKeyInfoMap,
    /// Key metadata labels are CBOR integers, without signed native narrowing.
    #[error("expected reader key metadata integer label")]
    ExpectedIntegerLabel,
    /// Key metadata entries exceed local work policy.
    #[error("reader key metadata count exceeded")]
    TooManyEntries,
}
