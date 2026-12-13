// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    IssuerCertificateScope, IssuerTrustErrorReason, ReaderCredentialError, ReaderSignatureSuite,
    SsiIssuerTrustContext,
};
use ssi_revocation::StatusChecker;
use ssi_trust::{SignatureVerifier, TrustConfig, TrustDecision};
use ssi_x509::{PublicKeyProfile, parse_subject_public_key_info_der};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const SEC1_UNCOMPRESSED: u8 = 4;
const P256_PUBLIC_KEY_BYTES: usize = 65;
const P384_PUBLIC_KEY_BYTES: usize = 97;
const P521_PUBLIC_KEY_BYTES: usize = 133;

/// Current reader credential and its actual evaluated SSI path/policy/status.
/// This supports uncompressed NIST P-256/P-384/P-521 signing keys and the available
/// projected B.1.7 checks. It is not complete Annex B, signature generation,
/// reader authorization by a holder, device proof or authenticated delivery.
pub struct ResolvedReaderCredential {
    public_key: Zeroizing<Vec<u8>>,
    context: SsiIssuerTrustContext,
    suite: ReaderSignatureSuite,
}
// Public key and all owned certificate/profile/policy data have protected owners.
impl ZeroizeOnDrop for ResolvedReaderCredential {}

/// Resolve a locally configured reader credential at the trusted current time.
/// The reader CA trust model is deployment policy (2021 B.1.7 / DIS B.1.5 note 1).
/// Reuse the existing SSI path/status composition in its generic purpose scope;
/// both path and status clocks use now, so issuer-at-signing expiry tolerance
/// cannot admit an expired reader credential. The configured anchor stays external
/// to the presented leaf-first certificate list, a local provisioning contract.
/// Require sole configured reader EKU, positive serial, existing strict path/status
/// baseline and supported reader field checks. No trust material is fetched.
/// # Errors
/// Returns fixed configuration, precise nested path/status or reader-field reasons.
pub fn resolve_ssi_reader_credential(
    certificates: &[Vec<u8>],
    configuration: TrustConfig,
    now: u64,
    signatures: &dyn SignatureVerifier,
    status: &dyn StatusChecker,
) -> Result<ResolvedReaderCredential, ReaderCredentialError> {
    crate::verify_reader_certificate::configuration(&configuration)?;
    let context = crate::verify_certificate_path::resolve_selected_path(
        certificates,
        configuration,
        now,
        now,
        IssuerCertificateScope::GenericMdoc,
        signatures,
        status,
    )?;
    let certificate = context
        .decision()
        .chain()
        .and_then(|chain| chain.certs.first())
        .ok_or_else(|| {
            crate::IssuerTrustError::from(IssuerTrustErrorReason::PathContextMismatch)
        })?;
    let PublicKeyProfile::Ec {
        curve: Some(curve), ..
    } = &certificate.profile.public_key
    else {
        return Err(
            crate::IssuerTrustError::from(IssuerTrustErrorReason::UnsupportedIssuerKey).into(),
        );
    };
    // The actual certificate profile retains SSI's curve OID even where its
    // legacy standalone SPKI algorithm enum has no wider NIST variant.
    let (suite, key_bytes) = match curve.as_str() {
        "1.2.840.10045.3.1.7" => (ReaderSignatureSuite::Es256P256, P256_PUBLIC_KEY_BYTES),
        "1.3.132.0.34" => (ReaderSignatureSuite::Es384P384, P384_PUBLIC_KEY_BYTES),
        "1.3.132.0.35" => (ReaderSignatureSuite::Es512P521, P521_PUBLIC_KEY_BYTES),
        _ => {
            return Err(crate::IssuerTrustError::from(
                IssuerTrustErrorReason::UnsupportedIssuerKey,
            )
            .into());
        }
    };
    let spki = parse_subject_public_key_info_der(&certificate.spki_der)
        .map_err(|_| crate::IssuerTrustError::from(IssuerTrustErrorReason::CertificateRejected))?;
    let public_key = spki.public_key.into_zeroizing();
    if public_key.len() != key_bytes || public_key.first() != Some(&SEC1_UNCOMPRESSED) {
        return Err(
            crate::IssuerTrustError::from(IssuerTrustErrorReason::UnsupportedIssuerKey).into(),
        );
    }
    crate::verify_reader_certificate::projected_profile(&context)?;
    Ok(ResolvedReaderCredential {
        public_key,
        context,
        suite,
    })
}
impl ResolvedReaderCredential {
    /// Return the exact ISO algorithm and curve selected by the actual leaf.
    #[must_use]
    pub const fn signature_suite(&self) -> ReaderSignatureSuite {
        self.suite
    }

    /// Borrow the selected actual leaf public key, never a caller replacement.
    /// ```compile_fail
    /// use mdoc_trust::ResolvedReaderCredential;
    /// fn invalid<'a>(owner: ResolvedReaderCredential) -> &'a [u8] {
    ///     owner.public_key_bytes()
    /// }
    /// ```
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }
    /// Borrow the exact immutable policy/roots used for this current credential.
    #[must_use]
    pub const fn configuration(&self) -> &TrustConfig {
        self.context.configuration()
    }
    /// Borrow the actual decision and selected chain, including configured anchor.
    /// The caller must omit the anchor when preparing this provisioning chain.
    /// ```compile_fail
    /// use mdoc_trust::ResolvedReaderCredential;
    /// use ssi_trust::TrustDecision;
    /// fn invalid<'a>(owner: ResolvedReaderCredential) -> &'a TrustDecision {
    ///     owner.decision()
    /// }
    /// ```
    #[must_use]
    pub const fn decision(&self) -> &TrustDecision {
        self.context.decision()
    }
    /// Return the retained current path/status evaluation snapshot.
    #[must_use]
    pub const fn evaluated_at(&self) -> u64 {
        self.context.evaluated_at()
    }
}
impl core::fmt::Debug for ResolvedReaderCredential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResolvedReaderCredential(REDACTED)")
    }
}
