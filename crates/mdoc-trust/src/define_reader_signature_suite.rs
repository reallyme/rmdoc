// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Exact ISO reader ECDSA registrations for the supported certificate curves.
/// These public algorithm identifiers contain no key material or identity data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReaderSignatureSuite {
    /// ES256 (-7) with NIST P-256, without inferring ESP256.
    Es256P256,
    /// ES384 (-35) with NIST P-384.
    Es384P384,
    /// ES512 (-36) with NIST P-521.
    Es512P521,
}
