// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    IssuerDigestIntegrity, SsiAuthenticatedMsoView, VerificationError, verify_issuer_digests,
};
use mdoc_core::{DeviceKeyAuthorizationMatch, match_device_key_authorizations};
use mdoc_crypto::Sha2DigestProvider;
use zeroize::ZeroizeOnDrop;

/// Issuer-item integrity and device-element grants from the same authenticated MSO.
/// Device namespaces themselves still require device signature/MAC and transcript
/// verification. Neither coverage nor an empty device map establishes device proof.
///
/// It cannot outlive the actual authenticated parsed MSO view:
/// ```compile_fail
/// use mdoc_crypto::Sha2DigestProvider;
/// use mdoc_verifier::{
///     SsiAuthenticatedMso, SsiMsoContentBindings, VerificationError,
///     verify_ssi_mso_content_bindings,
/// };
/// use zeroize::Zeroizing;
/// fn invalid<'a, P: Sha2DigestProvider>(
///     owner: &'a SsiAuthenticatedMso<'a, Zeroizing<Vec<u8>>>,
///     p: &P,
/// ) -> Result<SsiMsoContentBindings<'a, Zeroizing<Vec<u8>>>, VerificationError> {
///     let view = owner.view()?;
///     verify_ssi_mso_content_bindings(p, &view)
/// }
/// ```
pub struct SsiMsoContentBindings<'a, T: ZeroizeOnDrop> {
    mso: &'a SsiAuthenticatedMsoView<'a, T>,
    integrity: IssuerDigestIntegrity<'a>,
    authorizations: DeviceKeyAuthorizationMatch<'a>,
}

/// Compose existing digest/authorization operations using actual bound sources.
/// The caller cannot substitute a digest catalog, algorithm, key policy or device
/// map. 2021 9.1.2.5/9.1.3.4 and DIS 12.3.5/12.4.4 distinguish these checks
/// from the still-required device signature/MAC under the same authenticated key.
/// # Errors
/// Returns precise existing digest, missing grant, uncovered element or model reasons.
pub fn verify_ssi_mso_content_bindings<'a, T: ZeroizeOnDrop, P: Sha2DigestProvider + ?Sized>(
    provider: &P,
    mso: &'a SsiAuthenticatedMsoView<'a, T>,
) -> Result<SsiMsoContentBindings<'a, T>, VerificationError> {
    let document = mso.owner().issuer().input().document();
    let integrity = verify_issuer_digests(
        provider,
        mso.mso().value_digests(),
        document.issuer_signed().namespaces(),
    )?;
    let authorizations = match_device_key_authorizations(
        mso.mso().device_key_info().key_authorizations(),
        document.device_signed().namespaces(),
    )?;
    Ok(SsiMsoContentBindings {
        mso,
        integrity,
        authorizations,
    })
}
impl<'a, T: ZeroizeOnDrop> SsiMsoContentBindings<'a, T> {
    /// Borrow the actual authenticated MSO view and its issuer/document association.
    #[must_use]
    pub const fn authenticated_mso(&self) -> &'a SsiAuthenticatedMsoView<'a, T> {
        self.mso
    }
    /// Borrow integrity over the original issuer items and authenticated catalog.
    #[must_use]
    pub const fn issuer_integrity(&self) -> &IssuerDigestIntegrity<'a> {
        &self.integrity
    }
    /// Borrow grant coverage over the actual device map; this is not device proof.
    #[must_use]
    pub const fn device_authorizations(&self) -> &DeviceKeyAuthorizationMatch<'a> {
        &self.authorizations
    }
}
impl<T: ZeroizeOnDrop> core::fmt::Debug for SsiMsoContentBindings<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiMsoContentBindings(REDACTED)")
    }
}
