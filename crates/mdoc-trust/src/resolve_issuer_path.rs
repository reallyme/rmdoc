// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{IssuerCertificateScope, IssuerTrustError, IssuerTrustErrorReason};
use ssi_trust::{TrustConfig, TrustDecision};
use ssi_x509::X509Certificate;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Actual SSI path configuration and decision, before issuerAuth authentication.
/// The tentative signing time acquires meaning only after that same MSO is verified.
/// Certificate status is evaluated at the retained presentation time, not forever.
pub struct SsiIssuerTrustContext {
    pub(crate) configuration: TrustConfig,
    pub(crate) decision: TrustDecision,
    pub(crate) scope: IssuerCertificateScope,
    pub(crate) evaluated_at: u64,
    pub(crate) received_certificates: Zeroizing<Vec<X509Certificate>>,
}
// Both shared owners recursively clear owned certificate/name/key data on drop.
impl ZeroizeOnDrop for SsiIssuerTrustContext {}
impl Drop for SsiIssuerTrustContext {
    fn drop(&mut self) {
        self.evaluated_at.zeroize();
    }
}
impl SsiIssuerTrustContext {
    /// Borrow the exact immutable configuration used for the selected path.
    /// The borrow cannot escape its actual protected context owner:
    /// ```compile_fail
    /// use mdoc_trust::SsiIssuerTrustContext;
    /// use ssi_trust::TrustConfig;
    /// fn invalid_configuration<'a>(owner: SsiIssuerTrustContext) -> &'a TrustConfig {
    ///     owner.configuration()
    /// }
    /// ```
    #[must_use]
    pub const fn configuration(&self) -> &TrustConfig {
        &self.configuration
    }
    /// Borrow the actual shared decision and selected chain/evidence.
    /// ```compile_fail
    /// use mdoc_trust::SsiIssuerTrustContext;
    /// use ssi_trust::TrustDecision;
    /// fn invalid_decision<'a>(owner: SsiIssuerTrustContext) -> &'a TrustDecision {
    ///     owner.decision()
    /// }
    /// ```
    #[must_use]
    pub const fn decision(&self) -> &TrustDecision {
        &self.decision
    }
    /// Borrow only certificates actually received in issuerAuth `x5chain`.
    /// A locally configured anchor added by SSI path construction is not a
    /// received certificate and cannot satisfy a received-chain selection hint.
    /// The source is retained under the same path, status and presentation owner.
    #[must_use]
    pub fn received_certificates(&self) -> &[X509Certificate] {
        &self.received_certificates
    }
    /// Return the explicitly selected document scope.
    #[must_use]
    pub const fn scope(&self) -> IssuerCertificateScope {
        self.scope
    }
    /// Return the trusted current-time snapshot used for anchor and status checks.
    #[must_use]
    pub const fn evaluated_at(&self) -> u64 {
        self.evaluated_at
    }
}
impl core::fmt::Debug for SsiIssuerTrustContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiIssuerTrustContext(REDACTED)")
    }
}
/// Protected selected-path key/windows ready for the existing SSI issuer callback.
/// This proves certificate-path trust under the retained policy, not a valid MSO.
pub struct ResolvedIssuerPath {
    pub(crate) public_key: Zeroizing<Vec<u8>>,
    pub(crate) signer_validity: (u64, u64),
    pub(crate) anchor_validity: (u64, u64),
    pub(crate) context: Option<SsiIssuerTrustContext>,
}
impl ZeroizeOnDrop for ResolvedIssuerPath {}
impl ResolvedIssuerPath {
    /// Return the selected signer certificate's inclusive validity window.
    #[must_use]
    pub const fn signer_validity(&self) -> (u64, u64) {
        self.signer_validity
    }
    /// Return the selected IACA's inclusive validity window.
    #[must_use]
    pub const fn anchor_validity(&self) -> (u64, u64) {
        self.anchor_validity
    }
    /// Transfer the protected public key and actual trust context without raw copies.
    /// The reader's issuer bridge transfers this key immediately to SSI/COSE.
    /// # Errors
    /// Returns a fixed internal contract reason if context ownership is inconsistent.
    pub fn into_key_and_context(
        mut self,
    ) -> Result<(Zeroizing<Vec<u8>>, SsiIssuerTrustContext), IssuerTrustError> {
        let context = self
            .context
            .take()
            .ok_or(IssuerTrustErrorReason::ProviderContract)?;
        Ok((core::mem::take(&mut self.public_key), context))
    }
}
impl core::fmt::Debug for ResolvedIssuerPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResolvedIssuerPath(REDACTED)")
    }
}
