// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_crypto::CryptoError;
use thiserror::Error;
/// Fixed BLE interpretation/provider failures without UUIDs or peer data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum BleErrorReason {
    /// The actual capture/method collection does not belong to this selection.
    #[error("BLE acquisition association failed")]
    AcquisitionMismatch,
    /// The selected method has no supported BLE interpretation.
    #[error("unsupported BLE retrieval method")]
    UnsupportedMethod,
    /// The mdoc did not advertise the complementary role.
    #[error("BLE peer role is unavailable")]
    PeerRole,
    /// The native host cannot perform the selected reader role.
    #[error("BLE native role is unavailable")]
    NativeRole,
    /// The projected service UUID is the nil identifier.
    #[error("invalid BLE service UUID")]
    ServiceUuid,
    /// The selected handover/role requires its UUID from a different message.
    #[error("BLE handover UUID source mismatch")]
    UuidSource,
    /// Ident is exposed only by the reader's GATT-server role.
    #[error("BLE Ident is not required for this role")]
    IdentNotRequired,
    /// Shared protected-input/HKDF operations failed.
    #[error("BLE identifier derivation failed: {0}")]
    Crypto(CryptoError),
}
/// Allocation-free BLE domain error with stable typed reasons.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct BleError {
    reason: BleErrorReason,
}
impl BleError {
    /// Return a fixed reason without formatting native or credential evidence.
    #[must_use]
    pub const fn reason(self) -> BleErrorReason {
        self.reason
    }
}
impl From<BleErrorReason> for BleError {
    fn from(reason: BleErrorReason) -> Self {
        Self { reason }
    }
}
impl From<CryptoError> for BleError {
    fn from(error: CryptoError) -> Self {
        BleErrorReason::Crypto(error).into()
    }
}
