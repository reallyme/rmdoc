// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{AgeConclusion, IssuerAuthenticatedMdlAgeBinding, ProfileError, ProfileErrorReason};
use mdoc_core::ReturnedDisclosure;
use mdoc_verifier::AuthenticatedDocumentAssociation;
use zeroize::ZeroizeOnDrop;

/// Original-request age inference with issuer-profile and session/device proof.
/// The answer refers to authenticated MSO validFrom; a negative answer is not a
/// positive age admission. An absent witness remains undetermined. This receipt
/// does not change generic coverage counts or prove request delivery or consent.
pub struct SessionAuthenticatedMdlAgeBinding<'a> {
    issuer: &'a IssuerAuthenticatedMdlAgeBinding<'a>,
    document: &'a AuthenticatedDocumentAssociation<'a>,
}
// All identity/claim bytes remain borrowed through their protected actual owners.
impl ZeroizeOnDrop for SessionAuthenticatedMdlAgeBinding<'_> {}
impl<'a> SessionAuthenticatedMdlAgeBinding<'a> {
    /// Borrow the actual request target, issuer profile, witness and retention owner.
    #[must_use]
    pub const fn issuer_binding(&self) -> &'a IssuerAuthenticatedMdlAgeBinding<'a> {
        self.issuer
    }
    /// Borrow the actual verified document and its original session association.
    #[must_use]
    pub const fn document_authentication(&self) -> &'a AuthenticatedDocumentAssociation<'a> {
        self.document
    }
    /// Return safe original-validFrom-time inference, never a caller success flag.
    /// # Errors
    /// Return a fixed retained-inference contract failure without claim data.
    pub fn conclusion(&self) -> Result<AgeConclusion, ProfileError> {
        self.issuer.conclusion()
    }
    /// Return the authenticated time at which the issuer calculated the age claim.
    #[must_use]
    pub fn attested_at(&self) -> u64 {
        self.issuer.attested_at()
    }
    /// Borrow the exact original authenticated value; absence does not mean false.
    /// # Errors
    /// Return a fixed retained-source contract failure without received material.
    pub fn witness(&self) -> Result<Option<ReturnedDisclosure<'_>>, ProfileError> {
        self.issuer.witness()
    }
}

/// Bind the existing issuer-profile age result to its actual verified association.
/// Reuse SSI issuer/profile/status policy and the reader's exact device proof;
/// no alternate signature engine, age inference or caller assertion is introduced.
/// Equal bytes or a second view of the same document do not replace the owner.
/// Both operations must use the same trusted current evaluation snapshot.
///
/// The actual authentication handle must remain live:
/// ```compile_fail
/// use mdoc_mdl::{
///     IssuerAuthenticatedMdlAgeBinding, ProfileError, SessionAuthenticatedMdlAgeBinding,
///     bind_session_mdl_age,
/// };
/// use mdoc_verifier::AuthenticatedDocumentAssociation;
/// fn invalid<'a>(
///     age: &'a IssuerAuthenticatedMdlAgeBinding<'a>,
///     document: AuthenticatedDocumentAssociation<'a>,
/// ) -> Result<SessionAuthenticatedMdlAgeBinding<'a>, ProfileError> {
///     bind_session_mdl_age(age, &document)
/// }
/// ```
/// # Errors
/// Return a fixed actual-source or trusted-evaluation context mismatch.
pub fn bind_session_mdl_age<'a>(
    age: &'a IssuerAuthenticatedMdlAgeBinding<'a>,
    document: &'a AuthenticatedDocumentAssociation<'a>,
) -> Result<SessionAuthenticatedMdlAgeBinding<'a>, ProfileError> {
    if !core::ptr::eq(
        age.age_binding().owner().disclosure_match(),
        document.source(),
    ) || !core::ptr::eq(
        age.profile_receipt().claims().mdl().document(),
        document.source().document(),
    ) || age.profile_receipt().evaluated_at() != document.owner().evaluated_at()
    {
        return Err(ProfileErrorReason::ContextMismatch.into());
    }
    Ok(SessionAuthenticatedMdlAgeBinding {
        issuer: age,
        document,
    })
}
impl core::fmt::Debug for SessionAuthenticatedMdlAgeBinding<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionAuthenticatedMdlAgeBinding(REDACTED)")
    }
}
