// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, MsoDigestAlgorithm, ReaderError, ValueDigests, WireErrorReason,
};
use zeroize::Zeroizing;

fn check_error(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::Wire(_)
        | ErrorReason::ValueDigests(_)
        | ErrorReason::InputTooLarge
        | ErrorReason::AllocationFailed
        | ErrorReason::LengthOverflow
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}
fn check_view(view: &ValueDigests<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    let mut names = Vec::new();
    let mut total = 0_usize;
    for ns in view
        .namespaces()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        let ns = ns.map_err(|_| InvariantReason::ProviderFailure)?;
        let name = ns.name().as_str();
        if names.contains(&name) {
            return Err(InvariantReason::BytePreservation.into());
        }
        names.push(name);
        check_original_span(input, name.as_bytes())?;
        check_original_span(input, ns.as_encoded_digests())?;
        let found = view
            .find_namespace(ns.name())
            .map_err(|_| InvariantReason::ProviderFailure)?
            .ok_or(InvariantReason::BytePreservation)?;
        if found.as_encoded_digests().as_ptr() != ns.as_encoded_digests().as_ptr() {
            return Err(InvariantReason::BytePreservation.into());
        }
        let mut ids = Zeroizing::new(Vec::new());
        for entry in ns.entries().map_err(|_| InvariantReason::ProviderFailure)? {
            let entry = entry.map_err(|_| InvariantReason::ProviderFailure)?;
            let id = entry.digest_id().value();
            if id >= 2_147_483_648
                || ids.contains(&id)
                || entry.algorithm() != view.algorithm()
                || entry.digest_bytes().len() != view.algorithm().output_bytes()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            ids.push(id);
            check_original_span(input, entry.digest_bytes())?;
            check_original_span(input, entry.as_encoded_digest())?;
            let found = ns
                .find_digest(entry.digest_id())
                .map_err(|_| InvariantReason::ProviderFailure)?
                .ok_or(InvariantReason::BytePreservation)?;
            if found.digest_bytes().as_ptr() != entry.digest_bytes().as_ptr() {
                return Err(InvariantReason::BytePreservation.into());
            }
            total = total
                .checked_add(1)
                .ok_or(InvariantReason::BytePreservation)?;
        }
        if ids.is_empty() || ids.len() != ns.digest_count() {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    if names.is_empty() || names.len() != view.namespace_count() || total != view.digest_count() {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}

/// Exercise raw digest maps under all three exact SHA-2 wire selectors.
///
/// A nonempty map can match only one fingerprint length. Both encoding targets
/// have identical acceptance for these map/text/uint/bstr-only schema components.
/// No hashing, issuer authentication or trust decision is performed here.
///
/// # Errors
/// Returns fixed preservation, namespace/ID, length or rejection-domain failures.
pub fn exercise_value_digests(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let mut accepted = 0_usize;
    for algorithm in [
        MsoDigestAlgorithm::Sha256,
        MsoDigestAlgorithm::Sha384,
        MsoDigestAlgorithm::Sha512,
    ] {
        let old = ValueDigests::parse::<MAX_FUZZ_INPUT_BYTES>(
            input,
            algorithm,
            IsoEncodingProfile::Iso2021,
        );
        let draft = ValueDigests::parse::<MAX_FUZZ_INPUT_BYTES>(
            input,
            algorithm,
            IsoEncodingProfile::Edition2Draft,
        );
        if old.is_ok() != draft.is_ok() {
            return Err(InvariantReason::CanonicalEncoding.into());
        }
        if old.is_ok() {
            accepted = accepted
                .checked_add(1)
                .ok_or(InvariantReason::BytePreservation)?;
        }
        for result in [old, draft] {
            match result {
                Ok(view) => check_view(&view, input)?,
                Err(error) => check_error(error)?,
            }
        }
    }
    if accepted > 1 {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}
