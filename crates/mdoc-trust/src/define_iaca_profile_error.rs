// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::CertificateDetailsErrorReason;
use thiserror::Error;

/// Fixed failures for the selected mDL IACA root certificate profile.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum IacaProfileErrorReason {
    /// The context did not select the mDL certificate scope.
    #[error("IACA certificate scope rejected")]
    ScopeRejected,
    /// The sealed context did not contain its selected configured root.
    #[error("IACA certificate context rejected")]
    ContextRejected,
    /// The certificate is outside the required v3 syntax.
    #[error("IACA certificate version rejected")]
    VersionRejected,
    /// The certificate serial is empty, zero or exceeds the allowed size.
    #[error("IACA certificate serial rejected")]
    SerialRejected,
    /// The issuer and subject differ or a required common name is absent.
    #[error("IACA certificate name rejected")]
    NameRejected,
    /// The certificate validity exceeds the supported twenty-year ceiling.
    #[error("IACA certificate validity rejected")]
    ValidityRejected,
    /// The public key is outside the named, uncompressed ISO EC key profiles.
    #[error("IACA certificate public key rejected")]
    KeyRejected,
    /// The certificate signature algorithm is outside the ISO ECDSA profiles.
    #[error("IACA certificate signature profile rejected")]
    SignatureRejected,
    /// CA status or the mandatory zero path-length constraint failed.
    #[error("IACA certificate constraints rejected")]
    ConstraintsRejected,
    /// The root does not restrict key usage to certificate and CRL signing.
    #[error("IACA certificate key usage rejected")]
    KeyUsageRejected,
    /// A required extension or its prescribed criticality failed.
    #[error("IACA certificate extension rejected")]
    ExtensionRejected,
    /// The SKI differs from RFC 5280 method one for the original SPKI.
    #[error("IACA certificate key identifier rejected")]
    KeyIdentifierRejected,
    /// Original subject, contact or distribution-point fields failed.
    #[error("IACA certificate fields rejected: {0}")]
    Details(CertificateDetailsErrorReason),
}

/// Allocation-free IACA profile error with no retained certificate data.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("{reason}")]
pub struct IacaProfileError {
    reason: IacaProfileErrorReason,
}

impl IacaProfileError {
    /// Return the fixed profile failure.
    #[must_use]
    pub const fn reason(self) -> IacaProfileErrorReason {
        self.reason
    }
}

impl From<IacaProfileErrorReason> for IacaProfileError {
    fn from(reason: IacaProfileErrorReason) -> Self {
        Self { reason }
    }
}

impl From<crate::CertificateDetailsError> for IacaProfileError {
    fn from(error: crate::CertificateDetailsError) -> Self {
        IacaProfileErrorReason::Details(error.reason()).into()
    }
}
