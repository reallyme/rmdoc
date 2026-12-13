// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{VerificationError, VerificationErrorReason};
use mdoc_core::{IssuerNameSpaces, MsoDigestAlgorithm, ValueDigests};
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DigestAlgorithm, DigestValue, Sha2DigestProvider,
};

/// Item integrity tied to exact supplied digest-map and optional issuer-data views.
///
/// The caller still must authenticate the MSO and bind this map/algorithm to the
/// same document. This does not prove issuer trust, validity, device authentication,
/// holder presence or disclosure completeness. The injected provider is a trusted
/// computation capability; it must satisfy the SHA-2/constant-time contract.
///
/// The receipt cannot outlive its actual digest-map view:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, IssuerNameSpaces, MsoDigestAlgorithm, ValueDigests};
/// use mdoc_crypto::Sha2DigestProvider;
/// use mdoc_verifier::{IssuerDigestIntegrity, VerificationError, verify_issuer_digests};
/// fn invalid_catalog<'a, P: Sha2DigestProvider>(
///     p: &P,
///     encoded: &'a [u8],
///     issuer: Option<&'a IssuerNameSpaces<'a>>,
/// ) -> Result<IssuerDigestIntegrity<'a>, VerificationError> {
///     let catalog = ValueDigests::parse::<1024>(
///         encoded,
///         MsoDigestAlgorithm::Sha256,
///         IsoEncodingProfile::Iso2021,
///     )?;
///     verify_issuer_digests(p, &catalog, issuer)
/// }
/// ```
///
/// The receipt also retains the actual issuer-data view:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, IssuerNameSpaces, ValueDigests};
/// use mdoc_crypto::Sha2DigestProvider;
/// use mdoc_verifier::{IssuerDigestIntegrity, VerificationError, verify_issuer_digests};
/// fn invalid_issuer<'a, P: Sha2DigestProvider>(
///     p: &P,
///     catalog: &'a ValueDigests<'a>,
///     encoded: &'a [u8],
/// ) -> Result<IssuerDigestIntegrity<'a>, VerificationError> {
///     let issuer = IssuerNameSpaces::parse::<1024>(encoded, IsoEncodingProfile::Iso2021)?;
///     verify_issuer_digests(p, catalog, Some(&issuer))
/// }
/// ```
pub struct IssuerDigestIntegrity<'a> {
    catalog: &'a ValueDigests<'a>,
    issuer: Option<&'a IssuerNameSpaces<'a>>,
}

impl<'a> IssuerDigestIntegrity<'a> {
    /// Borrow the exact digest-map view used for this integrity check.
    #[must_use]
    pub const fn value_digests(&self) -> &'a ValueDigests<'a> {
        self.catalog
    }
    /// Borrow the exact issuer-data view, retaining explicit absence.
    #[must_use]
    pub const fn issuer_namespaces(&self) -> Option<&'a IssuerNameSpaces<'a>> {
        self.issuer
    }
    /// Return the checked received item count, including zero for absent data.
    #[must_use]
    pub const fn matched_item_count(&self) -> usize {
        match self.issuer {
            Some(items) => items.item_count(),
            None => 0,
        }
    }
}

/// Verify every received issuer item against its exact namespace/ID fingerprint.
///
/// 2021 9.1.2.5 / DIS 12.3.5 hash complete received
/// IssuerSignedItemBytes. Extra catalog entries are valid for selective disclosure;
/// absent issuer namespaces cause no digest operation and prove no disclosed data.
/// Parsed views bound item count/bytes. Expected fingerprint copies enter protected
/// stack owners immediately and clear on every exit. Hashing and constant-time
/// comparison remain in the injected provider, without a default software backend.
///
/// # Errors
/// Returns missing namespace/ID, mismatch, resource or fixed provider failures.
pub fn verify_issuer_digests<'a, P: Sha2DigestProvider + ?Sized>(
    provider: &P,
    catalog: &'a ValueDigests<'a>,
    issuer: Option<&'a IssuerNameSpaces<'a>>,
) -> Result<IssuerDigestIntegrity<'a>, VerificationError> {
    let algorithm = match catalog.algorithm() {
        MsoDigestAlgorithm::Sha256 => DigestAlgorithm::Sha256,
        MsoDigestAlgorithm::Sha384 => DigestAlgorithm::Sha384,
        MsoDigestAlgorithm::Sha512 => DigestAlgorithm::Sha512,
    };
    if let Some(issuer) = issuer {
        for namespace in issuer.namespaces()? {
            let namespace = namespace?;
            let expected = catalog
                .find_namespace(namespace.name())?
                .ok_or(VerificationErrorReason::MissingNamespace)?;
            for item in namespace.items()? {
                let item = item?;
                let fingerprint = expected
                    .find_digest(item.digest_id())?
                    .ok_or(VerificationErrorReason::MissingDigestId)?;
                let fingerprint = DigestValue::from_slice(algorithm, fingerprint.digest_bytes())
                    .map_err(|_| VerificationErrorReason::ProviderContract)?;
                provider
                    .verify_digest(algorithm, item.as_encoded(), &fingerprint)
                    .map_err(map_crypto_error)?;
            }
        }
    }
    Ok(IssuerDigestIntegrity { catalog, issuer })
}

fn map_crypto_error(error: CryptoError) -> VerificationError {
    match error.reason() {
        CryptoErrorReason::DigestMismatch => VerificationErrorReason::DigestMismatch,
        CryptoErrorReason::InputTooLarge => VerificationErrorReason::CryptoInputLimit,
        CryptoErrorReason::AllocationFailed => VerificationErrorReason::AllocationFailed,
        CryptoErrorReason::InvalidDigestLength
        | CryptoErrorReason::DigestAlgorithmMismatch
        | CryptoErrorReason::InvalidProviderOutput => VerificationErrorReason::ProviderContract,
        _ => VerificationErrorReason::ProviderFailed,
    }
    .into()
}

impl core::fmt::Debug for IssuerDigestIntegrity<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IssuerDigestIntegrity(REDACTED)")
    }
}
