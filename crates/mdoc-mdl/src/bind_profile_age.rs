// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{AgeConclusion, MdlAgeBinding, MdlProfileReceipt, ProfileError, ProfileErrorReason};
use mdoc_core::{DisclosureOrigin, ReturnedDisclosure};
use zeroize::ZeroizeOnDrop;

/// Original-request age inference bound to the actual successful issuer profile.
/// The statement concerns the credential subject's age at the authenticated
/// MSO `validFrom` time.
/// A negative answer is not positive age acceptance; no witness remains undetermined.
/// Device/session proof, holder consent and final batch acceptance remain separate.
pub struct IssuerAuthenticatedMdlAgeBinding<'a> {
    binding: &'a MdlAgeBinding<'a>,
    profile: &'a MdlProfileReceipt<'a>,
}
// No additional PII copy: both references retain the original protected owners.
impl ZeroizeOnDrop for IssuerAuthenticatedMdlAgeBinding<'_> {}

impl<'a> IssuerAuthenticatedMdlAgeBinding<'a> {
    /// Borrow the actual original request target, source intention and exact witness.
    #[must_use]
    pub const fn age_binding(&self) -> &'a MdlAgeBinding<'a> {
        self.binding
    }
    /// Borrow the successful issuer policy, trust/status and evaluation context.
    /// Its selected purpose remains separate from this original requested target.
    #[must_use]
    pub const fn profile_receipt(&self) -> &'a MdlProfileReceipt<'a> {
        self.profile
    }
    /// Report the safe original-validFrom-time answer, without aging false claims.
    /// Undetermined is insufficient authenticated disclosure, never authenticated false.
    /// # Errors
    /// Return a fixed contract failure if retained immutable inference is inconsistent.
    pub fn conclusion(&self) -> Result<AgeConclusion, ProfileError> {
        Ok(self.binding.conclusion()?)
    }
    /// Return the authenticated MSO time at which the issuer calculated age claims.
    /// 2021 7.2.5 and DIS 13.4.6 require this validity context.
    #[must_use]
    pub fn attested_at(&self) -> u64 {
        self.profile
            .claims()
            .authenticated_mso()
            .validity_info
            .valid_from
    }
    /// Borrow the exact authenticated issuer value; absence does not supply a claim.
    /// # Errors
    /// Return a fixed retained-source contract failure without input data.
    pub fn witness(&self) -> Result<Option<ReturnedDisclosure<'_>>, ProfileError> {
        Ok(self.binding.witness()?)
    }
}

/// Associate original-request age inference with an existing successful issuer profile.
/// Reuse SSI issuer signature/item-digest/validity checks and the existing trusted
/// issuer/status policy. No second signature or generic trust engine is introduced.
/// Identity is the actual mDL object, not byte equality or a caller success flag.
///
/// The receipt retains the actual successful profile owner:
/// ```compile_fail
/// use mdoc_mdl::{
///     IssuerAuthenticatedMdlAgeBinding, MdlAgeBinding, MdlProfileReceipt, ProfileError,
///     bind_mdl_profile_age,
/// };
/// fn invalid<'a>(
///     age: &'a MdlAgeBinding<'a>,
///     profile: MdlProfileReceipt<'a>,
/// ) -> Result<IssuerAuthenticatedMdlAgeBinding<'a>, ProfileError> {
///     bind_mdl_profile_age(age, &profile)
/// }
/// ```
/// # Errors
/// Return fixed context, device-authentication or immutable inference-contract reasons.
pub fn bind_mdl_profile_age<'a>(
    binding: &'a MdlAgeBinding<'a>,
    profile: &'a MdlProfileReceipt<'a>,
) -> Result<IssuerAuthenticatedMdlAgeBinding<'a>, ProfileError> {
    if !core::ptr::eq(binding.owner().mdl_document(), profile.claims().mdl()) {
        return Err(ProfileErrorReason::ContextMismatch.into());
    }
    if let Some(witness) = binding.witness()?
        && witness.origin() != DisclosureOrigin::Issuer
    {
        return Err(ProfileErrorReason::DeviceAuthenticationRequired.into());
    }
    // A successful issuer-only profile cannot authenticate a device claim. Reuse
    // its issuer interval as a consistency boundary without replacing the original
    // request's threshold with the independently selected profile purpose.
    let expected =
        crate::evaluate_profile_rules::age_conclusion(profile.claims(), binding.threshold)?;
    if binding.conclusion()? != expected {
        return Err(ProfileErrorReason::ProviderContract.into());
    }
    Ok(IssuerAuthenticatedMdlAgeBinding { binding, profile })
}

impl core::fmt::Debug for IssuerAuthenticatedMdlAgeBinding<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IssuerAuthenticatedMdlAgeBinding(REDACTED)")
    }
}
