// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MsoBindingErrorReason as Reason, SsiAuthenticatedIssuer, VerificationError};
use mdoc_core::{MAX_MSO_ENCODED_BYTES, UnverifiedMso};
use zeroize::ZeroizeOnDrop;

/// Original authenticated MSO bytes tied to the actual successful SSI issuer proof.
/// The payload is retained by shared issuer verification, never reconstructed
/// from SSI's typed model. Issuer certificate policy/status/time retain the same
/// configured resolver context and snapshot. No device-key validity, device proof,
/// credential administrative status, holder liveness or full acceptance is implied.
///
/// The receipt cannot escape its actual issuer proof:
/// ```compile_fail
/// use mdoc_crypto::Sign1Suite;
/// use mdoc_verifier::{
///     SsiAuthenticatedMso, SsiIssuerInput, VerificationError, authenticate_ssi_issuer_input,
///     bind_ssi_authenticated_mso,
/// };
/// use ssi_mdoc::MdocCertificatePathValidation;
/// use zeroize::Zeroizing;
/// fn invalid<'a>(
///     input: &'a SsiIssuerInput<'a>,
///     now: u64,
///     resolver: impl FnOnce(
///         &[Vec<u8>],
///         u64,
///     ) -> Option<(MdocCertificatePathValidation, Zeroizing<Vec<u8>>)>,
/// ) -> Result<SsiAuthenticatedMso<'a, Zeroizing<Vec<u8>>>, VerificationError> {
///     let issuer = authenticate_ssi_issuer_input(input, now, &[Sign1Suite::Es256P256], resolver)?;
///     bind_ssi_authenticated_mso(&issuer)
/// }
/// ```
pub struct SsiAuthenticatedMso<'a, T: ZeroizeOnDrop> {
    issuer: &'a SsiAuthenticatedIssuer<'a, T>,
}
impl<T: ZeroizeOnDrop> ZeroizeOnDrop for SsiAuthenticatedMso<'_, T> {}

/// Recover and validate the exact MSO using the successful SSI callback's key.
/// 2021 9.1.2.4 / DIS 12.3.4 bind the MSO's document, device key,
/// authorizations, digest selector/map and validity inside one signed payload.
/// Borrow SSI's protected original signed payload from the successful issuer
/// receipt. No key copy, second signature operation, trust/status callback or
/// local COSE parser is required. Exact ES256 remains the supported issuer lane.
/// # Errors
/// Returns fixed signature, storage, exact model/profile or context reasons.
pub fn bind_ssi_authenticated_mso<'a, T: ZeroizeOnDrop>(
    issuer: &'a SsiAuthenticatedIssuer<'a, T>,
) -> Result<SsiAuthenticatedMso<'a, T>, VerificationError> {
    let result = SsiAuthenticatedMso { issuer };
    result.view()?;
    Ok(result)
}

impl<'a, T: ZeroizeOnDrop> SsiAuthenticatedMso<'a, T> {
    /// Borrow the actual SSI proof and its unchanged resolver context/snapshot.
    #[must_use]
    pub const fn issuer(&self) -> &'a SsiAuthenticatedIssuer<'a, T> {
        self.issuer
    }
    /// Borrow complete authenticated MSO tag 24 bytes without re-encoding.
    /// ```compile_fail
    /// use mdoc_verifier::SsiAuthenticatedMso;
    /// use zeroize::Zeroizing;
    /// fn invalid<'a>(owner: SsiAuthenticatedMso<'a, Zeroizing<Vec<u8>>>) -> &'a [u8] {
    ///     owner.as_encoded()
    /// }
    /// ```
    #[must_use]
    pub fn as_encoded(&self) -> &[u8] {
        self.issuer.verified_document().signed_mso_cbor()
    }
    /// Borrow a sealed parsed view under the original response encoding profile.
    /// # Errors
    /// Returns fixed model/resource or actual document/version mismatch reasons.
    pub fn view(&self) -> Result<SsiAuthenticatedMsoView<'_, T>, VerificationError> {
        let document = self.issuer.input().document();
        let mso = UnverifiedMso::parse::<MAX_MSO_ENCODED_BYTES>(
            self.issuer.verified_document().signed_mso_cbor(),
            document.response().encoding_profile(),
        )?;
        mso.version().ensure_supported_major()?;
        mso.version()
            .ensure_major_not_newer_than(document.response().version())?;
        if mso.document_type().as_str() != document.document_type().as_str()
            || mso.document_type().as_str() != self.issuer.verified_document().doc_type()
        {
            return Err(Reason::DocumentMismatch.into());
        }
        Ok(SsiAuthenticatedMsoView { owner: self, mso })
    }
}

/// Exact parsed fields from one authenticated payload and its actual issuer proof.
/// Key containers remain unverified COSE key material, timestamps retain their
/// wire views, and authenticated status metadata is not a status-check result.
///
/// The view cannot outlive its protected raw payload owner:
/// ```compile_fail
/// use mdoc_verifier::{SsiAuthenticatedMso, SsiAuthenticatedMsoView, VerificationError};
/// use zeroize::Zeroizing;
/// fn invalid<'a>(
///     owner: SsiAuthenticatedMso<'a, Zeroizing<Vec<u8>>>,
/// ) -> Result<SsiAuthenticatedMsoView<'a, Zeroizing<Vec<u8>>>, VerificationError> {
///     owner.view()
/// }
/// ```
pub struct SsiAuthenticatedMsoView<'a, T: ZeroizeOnDrop> {
    owner: &'a SsiAuthenticatedMso<'a, T>,
    mso: UnverifiedMso<'a>,
}
impl<'a, T: ZeroizeOnDrop> SsiAuthenticatedMsoView<'a, T> {
    /// Borrow the protected raw MSO receipt from which every field is projected.
    #[must_use]
    pub const fn owner(&self) -> &'a SsiAuthenticatedMso<'a, T> {
        self.owner
    }
    /// Borrow exact parsed fields; key usability/status/time interpretation stay distinct.
    #[must_use]
    pub const fn mso(&self) -> &UnverifiedMso<'a> {
        &self.mso
    }
}
impl<T: ZeroizeOnDrop> core::fmt::Debug for SsiAuthenticatedMso<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiAuthenticatedMso(REDACTED)")
    }
}
impl<T: ZeroizeOnDrop> core::fmt::Debug for SsiAuthenticatedMsoView<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiAuthenticatedMsoView(REDACTED)")
    }
}
