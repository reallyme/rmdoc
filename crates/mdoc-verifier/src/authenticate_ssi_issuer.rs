// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MsoBindingErrorReason, SsiIssuerInput, VerificationError, VerificationErrorReason};
use mdoc_crypto::Sign1Suite;

use ssi_mdoc::{
    MdocCertificatePathValidation, MdocIssuerAuthenticationPolicy, MdocIssuerAuthenticationSuite,
    MdocIssuerCertificatePathValidation, MdocValidationProfile, VerifiedMdoc,
    verify_issuer_signed_mdoc_with_x5chain_policy,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

const P256_PUBLIC_KEY_BYTES: usize = 65;
const P384_PUBLIC_KEY_BYTES: usize = 97;
const P521_PUBLIC_KEY_BYTES: usize = 133;

/// Issuer authentication over the actual prepared input and its resolver context.
/// This covers SSI's issuer signature, item digests and MSO/IACA validity checks.
/// Holder/session authentication, complete ISO conformance and acceptance remain
/// separate operations. Use `bind_ssi_authenticated_mso` for exact raw MSO profile
/// and content-source binding. Resolver context is inaccessible until authentication succeeds.
pub struct SsiAuthenticatedIssuer<'a, T: ZeroizeOnDrop> {
    input: &'a SsiIssuerInput<'a>,
    verified: VerifiedMdoc,
    context: T,
}
// SSI's owned result clears credential/MSO fields on drop. The caller's context
// must also clear owned sensitive data; original bytes retain their input owner.
impl<T: ZeroizeOnDrop> ZeroizeOnDrop for SsiAuthenticatedIssuer<'_, T> {}

/// Authenticate the exact issuer input under a nonempty explicit issuer-signature
/// suite policy (ES256/P-256, ES384/P-384 or ES512/P-521).
///
/// The trusted resolver owns certificate parsing, path and profile validation,
/// revocation, anchor selection and issuer authorization. It receives an
/// unverified signing timestamp for path selection, so no irreversible decision
/// should precede final authentication. SSI binds the resolver's key to the
/// original signer certificate and its named curve, then checks the exact
/// received MSO, item digests, validity window and edition profile. The context
/// and shared result are destroyed on every failure path.
///
/// # Errors
/// Returns fixed suite-policy, trust, key-binding and authentication reasons.
pub fn authenticate_ssi_issuer_input<'a, T: ZeroizeOnDrop>(
    input: &'a SsiIssuerInput<'a>,
    now_unix: u64,
    allowed_suites: &[Sign1Suite],
    resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<(MdocCertificatePathValidation, T)>,
) -> Result<SsiAuthenticatedIssuer<'a, T>, VerificationError> {
    let policy = suite_policy(allowed_suites)?;
    let mut state = Resolution::new();
    let result = verify_issuer_signed_mdoc_with_x5chain_policy(
        input.ssi_document(),
        profile(input),
        &policy,
        |suite, chain, signed| {
            let maximum = match suite {
                MdocIssuerAuthenticationSuite::Es256P256 => P256_PUBLIC_KEY_BYTES,
                MdocIssuerAuthenticationSuite::Es384P384 => P384_PUBLIC_KEY_BYTES,
                MdocIssuerAuthenticationSuite::Es512P521 => P521_PUBLIC_KEY_BYTES,
                _ => {
                    state.trust_rejected = true;
                    return None;
                }
            };
            state
                .resolve(resolver, chain, signed, maximum)
                .map(|mut path| MdocIssuerCertificatePathValidation {
                    suite: suite.into(),
                    public_key_sec1: core::mem::take(&mut *path.public_key).into(),
                    not_before_unix: path.not_before_unix,
                    not_after_unix: path.not_after_unix,
                    iaca_not_before_unix: path.iaca_not_before_unix,
                    iaca_not_after_unix: path.iaca_not_after_unix,
                })
        },
        now_unix,
    );
    state.finish(input, result)
}

fn profile(input: &SsiIssuerInput<'_>) -> MdocValidationProfile {
    if input.document().response().encoding_profile() == mdoc_core::IsoEncodingProfile::Iso2021 {
        MdocValidationProfile::Iso18013_5_2021
    } else {
        MdocValidationProfile::Edition2Draft
    }
}

struct Resolution<T> {
    context: Option<T>,
    trust_rejected: bool,
    key_failure: Option<MsoBindingErrorReason>,
}
impl<T: ZeroizeOnDrop> Resolution<T> {
    fn new() -> Self {
        Self {
            context: None,
            trust_rejected: false,
            key_failure: None,
        }
    }
    fn resolve(
        &mut self,
        resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<(MdocCertificatePathValidation, T)>,
        chain: &[Vec<u8>],
        signed: u64,
        maximum: usize,
    ) -> Option<MdocCertificatePathValidation> {
        let Some((mut path, context)) = resolver(chain, signed) else {
            self.trust_rejected = true;
            return None;
        };
        if path.not_before_unix > path.not_after_unix
            || path.iaca_not_before_unix > path.iaca_not_after_unix
        {
            path.public_key.zeroize();
            self.trust_rejected = true;
            return None;
        }
        if path.public_key.len() > maximum {
            self.key_failure = Some(MsoBindingErrorReason::IssuerKeyLimit);
            return None;
        }
        self.context = Some(context);
        Some(path)
    }
    fn finish<'a>(
        self,
        input: &'a SsiIssuerInput<'a>,
        result: Result<VerifiedMdoc, ssi_mdoc::MdocEnvelopeError>,
    ) -> Result<SsiAuthenticatedIssuer<'a, T>, VerificationError> {
        let verified = result.map_err(|_| {
            if let Some(reason) = self.key_failure {
                VerificationErrorReason::MsoBinding(reason)
            } else if self.trust_rejected {
                VerificationErrorReason::IssuerTrustRejected
            } else {
                VerificationErrorReason::IssuerAuthenticationFailed
            }
        })?;
        Ok(SsiAuthenticatedIssuer {
            input,
            verified,
            context: self
                .context
                .ok_or(VerificationErrorReason::ProviderContract)?,
        })
    }
}
impl<'a, T: ZeroizeOnDrop> SsiAuthenticatedIssuer<'a, T> {
    /// Borrow the actual prepared input and received document association.
    #[must_use]
    pub const fn input(&self) -> &'a SsiIssuerInput<'a> {
        self.input
    }
    /// Borrow the SSI-authenticated issuer data; caller-created copies need protection.
    #[must_use]
    pub const fn verified_document(&self) -> &VerifiedMdoc {
        &self.verified
    }
    /// Borrow the context produced by the exact certificate-path callback.
    #[must_use]
    pub const fn context(&self) -> &T {
        &self.context
    }
}
impl<T: ZeroizeOnDrop> core::fmt::Debug for SsiAuthenticatedIssuer<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiAuthenticatedIssuer(REDACTED)")
    }
}

fn suite_policy(
    allowed: &[Sign1Suite],
) -> Result<MdocIssuerAuthenticationPolicy, VerificationError> {
    const MAX_ISSUER_SUITES: usize = 3;
    if allowed.is_empty() || allowed.len() > MAX_ISSUER_SUITES {
        return Err(VerificationErrorReason::IssuerSignaturePolicyRejected.into());
    }
    let mut checked = Vec::new();
    checked
        .try_reserve_exact(allowed.len())
        .map_err(|_| VerificationErrorReason::AllocationFailed)?;
    for (index, suite) in allowed.iter().enumerate() {
        if allowed.iter().take(index).any(|previous| previous == suite) {
            return Err(VerificationErrorReason::IssuerSignaturePolicyRejected.into());
        }
        let suite = match suite {
            Sign1Suite::Es256P256 => MdocIssuerAuthenticationSuite::Es256P256,
            Sign1Suite::Es384P384 => MdocIssuerAuthenticationSuite::Es384P384,
            Sign1Suite::Es512P521 => MdocIssuerAuthenticationSuite::Es512P521,
            _ => return Err(VerificationErrorReason::IssuerSignaturePolicyRejected.into()),
        };
        checked.push(suite.into());
    }
    Ok(MdocIssuerAuthenticationPolicy {
        allowed_suites: checked.into(),
    })
}
