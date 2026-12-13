// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    SsiAuthenticatedIssuer, SsiIssuerInput, VerificationError, VerificationErrorReason,
    authenticate_ssi_issuer_input,
};
use mdoc_trust::{
    IssuerCertificateScope, IssuerTrustError, SsiIssuerTrustContext, resolve_ssi_issuer_path,
};
use ssi_revocation::StatusChecker;
use ssi_trust::{SignatureVerifier, TrustConfig};

/// Authenticate issuer data with the actual SSI path, profile, anchor and status
/// policy selected at its tentative signing time. Certificate status uses trusted
/// presentation time. Context is exposed only after the same issuerAuth, item
/// digests and MSO validity pass SSI verification. No device or reader proof is implied.
/// Configuration is owned and retained; this adapter supplies no default trust roots,
/// network fetcher, profile preset or cryptographic backend.
/// # Errors
/// Returns fixed typed trust/configuration or existing issuer authentication failures.
pub fn authenticate_ssi_issuer_with_trust<'a>(
    input: &'a SsiIssuerInput<'a>,
    now: u64,
    scope: IssuerCertificateScope,
    configuration: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
    signatures: &dyn SignatureVerifier,
    status: &dyn StatusChecker,
) -> Result<SsiAuthenticatedIssuer<'a, SsiIssuerTrustContext>, VerificationError> {
    if scope == IssuerCertificateScope::MobileDrivingLicence
        && input.document().document_type().as_str() != "org.iso.18013.5.1.mDL"
    {
        return Err(VerificationErrorReason::IssuerScopeMismatch.into());
    }
    let mut trust_failure = None;
    authenticate_ssi_issuer_input(
        input,
        now,
        &[
            mdoc_crypto::Sign1Suite::Es256P256,
            mdoc_crypto::Sign1Suite::Es384P384,
            mdoc_crypto::Sign1Suite::Es512P521,
        ],
        |chain, signed| {
            let resolution = (|| {
                let configured = configuration(signed)?;
                let resolved = resolve_ssi_issuer_path(
                    chain, configured, signed, now, scope, signatures, status,
                )?;
                let (start, end) = resolved.signer_validity();
                let (anchor_start, anchor_end) = resolved.anchor_validity();
                let (key, context) = resolved.into_key_and_context()?;
                Ok::<_, IssuerTrustError>((
                    ssi_mdoc::MdocCertificatePathValidation {
                        public_key: key,
                        not_before_unix: start,
                        not_after_unix: end,
                        iaca_not_before_unix: anchor_start,
                        iaca_not_after_unix: anchor_end,
                    },
                    context,
                ))
            })();
            match resolution {
                Ok(parts) => Some(parts),
                Err(error) => {
                    trust_failure = Some(error);
                    None
                }
            }
        },
    )
    .map_err(|error| {
        trust_failure.map_or(error, |trust| {
            VerificationErrorReason::IssuerCertificateTrust(trust).into()
        })
    })
}
