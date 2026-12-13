// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Backend-independent integrity failures and explicit absent disclosure.

#[path = "support/create_fixtures.rs"]
mod fixtures;
use core::cell::Cell;
use fixtures::{TestError, catalog, issuer, item};
use mdoc_core::{IsoEncodingProfile, IssuerNameSpaces, MsoDigestAlgorithm, ValueDigests};
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DigestAlgorithm, DigestValue, Sha2DigestProvider,
};
use mdoc_verifier::{VerificationError, VerificationErrorReason, verify_issuer_digests};

struct FailingProvider {
    reason: CryptoErrorReason,
    calls: Cell<usize>,
}
impl Sha2DigestProvider for FailingProvider {
    fn digest(
        &self,
        _algorithm: DigestAlgorithm,
        _input: &[u8],
    ) -> Result<DigestValue, CryptoError> {
        Err(CryptoErrorReason::InvalidProviderOutput.into())
    }
    fn verify_digest(
        &self,
        _algorithm: DigestAlgorithm,
        _input: &[u8],
        _expected: &DigestValue,
    ) -> Result<(), CryptoError> {
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(CryptoErrorReason::LengthOverflow)?,
        );
        Err(self.reason.into())
    }
}

#[test]
fn configured_provider_failures_map_to_fixed_distinct_reasons() -> Result<(), TestError> {
    let a = item(0, true)?;
    let received = issuer(&[("a", &[a.as_bytes()])])?;
    let input = catalog(&[("a", &[(0, &[0; 32])])])?;
    let map = ValueDigests::parse::<4096>(
        input.as_bytes(),
        MsoDigestAlgorithm::Sha256,
        IsoEncodingProfile::Iso2021,
    )?;
    let items = IssuerNameSpaces::parse::<4096>(received.as_bytes(), IsoEncodingProfile::Iso2021)?;
    for (failure, expected) in [
        (
            CryptoErrorReason::DigestMismatch,
            VerificationErrorReason::DigestMismatch,
        ),
        (
            CryptoErrorReason::InputTooLarge,
            VerificationErrorReason::CryptoInputLimit,
        ),
        (
            CryptoErrorReason::AllocationFailed,
            VerificationErrorReason::AllocationFailed,
        ),
        (
            CryptoErrorReason::InvalidDigestLength,
            VerificationErrorReason::ProviderContract,
        ),
        (
            CryptoErrorReason::DigestAlgorithmMismatch,
            VerificationErrorReason::ProviderContract,
        ),
        (
            CryptoErrorReason::InvalidProviderOutput,
            VerificationErrorReason::ProviderContract,
        ),
        (
            CryptoErrorReason::DigestFailed,
            VerificationErrorReason::ProviderFailed,
        ),
        (
            CryptoErrorReason::EntropyUnavailable,
            VerificationErrorReason::ProviderFailed,
        ),
    ] {
        let p = FailingProvider {
            reason: failure,
            calls: Cell::new(0),
        };
        let dynamic: &dyn Sha2DigestProvider = &p;
        assert_eq!(
            verify_issuer_digests(dynamic, &map, Some(&items))
                .err()
                .map(VerificationError::reason),
            Some(expected)
        );
        assert_eq!(p.calls.get(), 1);
    }
    Ok(())
}

#[test]
fn absent_issuer_data_and_missing_bindings_never_call_hash_provider() -> Result<(), TestError> {
    let p = FailingProvider {
        reason: CryptoErrorReason::DigestFailed,
        calls: Cell::new(0),
    };
    let a = item(0, true)?;
    let received = issuer(&[("a", &[a.as_bytes()])])?;
    let items = IssuerNameSpaces::parse::<4096>(received.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let input = catalog(&[("a", &[(7, &[0; 32])])])?;
    let map = ValueDigests::parse::<4096>(
        input.as_bytes(),
        MsoDigestAlgorithm::Sha256,
        IsoEncodingProfile::Iso2021,
    )?;
    let empty = verify_issuer_digests(&p, &map, None)?;
    assert_eq!(empty.matched_item_count(), 0);
    assert!(empty.issuer_namespaces().is_none());
    assert_eq!(
        verify_issuer_digests(&p, &map, Some(&items))
            .err()
            .map(VerificationError::reason),
        Some(VerificationErrorReason::MissingDigestId)
    );
    let input = catalog(&[("b", &[(0, &[0; 32])])])?;
    let map = ValueDigests::parse::<4096>(
        input.as_bytes(),
        MsoDigestAlgorithm::Sha256,
        IsoEncodingProfile::Iso2021,
    )?;
    assert_eq!(
        verify_issuer_digests(&p, &map, Some(&items))
            .err()
            .map(VerificationError::reason),
        Some(VerificationErrorReason::MissingNamespace)
    );
    assert_eq!(p.calls.get(), 0);
    assert_eq!(
        core::mem::size_of::<VerificationError>(),
        core::mem::size_of::<VerificationErrorReason>()
    );
    Ok(())
}
