// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, IssuerNameSpaces, MsoDigestAlgorithm, ReaderError,
    Tag24ErrorReason, ValueDigests, WireErrorReason,
};
use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider};
use mdoc_verifier::{VerificationErrorReason, verify_issuer_digests};

fn rejected(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract)
        | ErrorReason::Tag24(Tag24ErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::Tag24(_)
        | ErrorReason::ValueDigests(_)
        | ErrorReason::IssuerNamespaces(_)
        | ErrorReason::IssuerItem(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}

fn checked_success(
    map: &ValueDigests<'_>,
    issuer: Option<&IssuerNameSpaces<'_>>,
) -> Result<(), InvariantError> {
    let algorithm = match map.algorithm() {
        MsoDigestAlgorithm::Sha256 => DigestAlgorithm::Sha256,
        MsoDigestAlgorithm::Sha384 => DigestAlgorithm::Sha384,
        MsoDigestAlgorithm::Sha512 => DigestAlgorithm::Sha512,
    };
    if let Some(issuer) = issuer {
        for ns in issuer
            .namespaces()
            .map_err(|_| InvariantReason::ProviderFailure)?
        {
            let ns = ns.map_err(|_| InvariantReason::ProviderFailure)?;
            let expected = map
                .find_namespace(ns.name())
                .map_err(|_| InvariantReason::ProviderFailure)?
                .ok_or(InvariantReason::BytePreservation)?;
            for item in ns.items().map_err(|_| InvariantReason::ProviderFailure)? {
                let item = item.map_err(|_| InvariantReason::ProviderFailure)?;
                let digest = ReallyMeCrypto
                    .digest(algorithm, item.as_encoded())
                    .map_err(|_| InvariantReason::ProviderFailure)?;
                let expected = expected
                    .find_digest(item.digest_id())
                    .map_err(|_| InvariantReason::ProviderFailure)?
                    .ok_or(InvariantReason::BytePreservation)?;
                // Test-only equality independently checks the composition result;
                // the product delegates constant-time comparison to its provider.
                if digest.as_bytes() != expected.digest_bytes() {
                    return Err(InvariantReason::BytePreservation.into());
                }
            }
        }
    }
    Ok(())
}

/// Exercise exact issuer-item integrity with algorithm/map/optional-data framing.
///
/// The first byte selects SHA-256/384/512 modulo three. Two big-endian bytes
/// select the map length; remaining bytes are optional issuer namespaces. These
/// lengths are a test input envelope, not an mdoc wire protocol.
///
/// # Errors
/// Returns fixed provider, exact-input, receipt or rejection-domain failures.
pub fn exercise_issuer_integrity(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES || input.len() < 3 {
        return Ok(());
    }
    let algorithm = match input[0] % 3 {
        0 => MsoDigestAlgorithm::Sha256,
        1 => MsoDigestAlgorithm::Sha384,
        _ => MsoDigestAlgorithm::Sha512,
    };
    let length = usize::from(u16::from_be_bytes([input[1], input[2]]));
    let end = 3_usize
        .checked_add(length)
        .ok_or(InvariantReason::ByteLimit)?;
    let Some(encoded_map) = input.get(3..end) else {
        return Ok(());
    };
    let encoded_issuer = input.get(end..).ok_or(InvariantReason::ByteLimit)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let map = match ValueDigests::parse::<MAX_FUZZ_INPUT_BYTES>(encoded_map, algorithm, profile)
        {
            Ok(map) => map,
            Err(error) => {
                rejected(error)?;
                continue;
            }
        };
        let issuer = if encoded_issuer.is_empty() {
            None
        } else {
            match IssuerNameSpaces::parse::<MAX_FUZZ_INPUT_BYTES>(encoded_issuer, profile) {
                Ok(issuer) => Some(issuer),
                Err(error) => {
                    rejected(error)?;
                    continue;
                }
            }
        };
        match verify_issuer_digests(&ReallyMeCrypto, &map, issuer.as_ref()) {
            Ok(receipt) => {
                if !core::ptr::eq(receipt.value_digests(), &map)
                    || receipt.matched_item_count()
                        != issuer.as_ref().map_or(0, IssuerNameSpaces::item_count)
                    || !match (receipt.issuer_namespaces(), issuer.as_ref()) {
                        (None, None) => true,
                        (Some(a), Some(b)) => core::ptr::eq(a, b),
                        _ => false,
                    }
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
                checked_success(&map, issuer.as_ref())?;
            }
            Err(error) => match error.reason() {
                VerificationErrorReason::MissingNamespace
                | VerificationErrorReason::MissingDigestId
                | VerificationErrorReason::DigestMismatch
                | VerificationErrorReason::CryptoInputLimit
                | VerificationErrorReason::AllocationFailed => {}
                _ => return Err(InvariantReason::ProviderFailure.into()),
            },
        }
    }
    Ok(())
}
