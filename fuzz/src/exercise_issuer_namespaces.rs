// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    ElementIdentifier, ErrorReason, IsoEncodingProfile, IssuerNameSpaces, MAX_ISO_DIGEST_ID,
    Namespace, ReaderError, WireErrorReason,
};
use zeroize::Zeroizing;

use crate::verify_borrowed_span::check_original_span;
use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};

fn reject(error: ReaderError) -> Result<(), InvariantError> {
    match error.reason() {
        ErrorReason::Wire(WireErrorReason::ProviderContract)
        | ErrorReason::Tag24(mdoc_core::Tag24ErrorReason::ProviderContract) => {
            Err(InvariantReason::ProviderFailure.into())
        }
        ErrorReason::InputTooLarge
        | ErrorReason::LengthOverflow
        | ErrorReason::AllocationFailed
        | ErrorReason::EmptyIdentifier
        | ErrorReason::IdentifierTooLong
        | ErrorReason::Wire(_)
        | ErrorReason::Tag24(_)
        | ErrorReason::IssuerItem(_)
        | ErrorReason::IssuerNamespaces(_) => Ok(()),
        _ => Err(InvariantReason::RejectionReason.into()),
    }
}

fn checked_view(view: &IssuerNameSpaces<'_>, input: &[u8]) -> Result<(), InvariantError> {
    if view.as_encoded() != input || view.as_encoded().as_ptr() != input.as_ptr() {
        return Err(InvariantReason::BytePreservation.into());
    }
    let mut names = Vec::new();
    let mut total = 0_usize;
    for namespace in view
        .namespaces()
        .map_err(|_| InvariantReason::ProviderFailure)?
    {
        let namespace = namespace.map_err(|_| InvariantReason::ProviderFailure)?;
        let name = namespace.name().as_str();
        if names.contains(&name) {
            return Err(InvariantReason::BytePreservation.into());
        }
        names.push(name);
        check_original_span(input, name.as_bytes())?;
        check_original_span(input, namespace.as_encoded_items())?;
        let name_owner = Namespace::new(name).map_err(|_| InvariantReason::ProviderFailure)?;
        let found = view
            .find_namespace(&name_owner)
            .map_err(|_| InvariantReason::ProviderFailure)?
            .ok_or(InvariantReason::BytePreservation)?;
        if found.as_encoded_items().as_ptr() != namespace.as_encoded_items().as_ptr() {
            return Err(InvariantReason::BytePreservation.into());
        }
        let mut ids = Zeroizing::new(Vec::new());
        let mut identifiers = Vec::new();
        for item in namespace
            .items()
            .map_err(|_| InvariantReason::ProviderFailure)?
        {
            let item = item.map_err(|_| InvariantReason::ProviderFailure)?;
            let id = item.digest_id().value();
            let identifier = item.element_identifier().as_str();
            if id > MAX_ISO_DIGEST_ID || ids.contains(&id) || identifiers.contains(&identifier) {
                return Err(InvariantReason::BytePreservation.into());
            }
            ids.push(id);
            identifiers.push(identifier);
            check_original_span(input, item.as_encoded())?;
            check_original_span(input, item.as_payload())?;
            check_original_span(input, item.element_value_cbor())?;
            check_original_span(input, identifier.as_bytes())?;
            let key =
                ElementIdentifier::new(identifier).map_err(|_| InvariantReason::ProviderFailure)?;
            let by_name = namespace
                .find_element(&key)
                .map_err(|_| InvariantReason::ProviderFailure)?
                .ok_or(InvariantReason::BytePreservation)?;
            let by_digest = namespace
                .find_digest(item.digest_id())
                .map_err(|_| InvariantReason::ProviderFailure)?
                .ok_or(InvariantReason::BytePreservation)?;
            if by_name.as_encoded().as_ptr() != item.as_encoded().as_ptr()
                || by_digest.as_encoded().as_ptr() != item.as_encoded().as_ptr()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            total = total
                .checked_add(1)
                .ok_or(InvariantReason::BytePreservation)?;
        }
        if ids.len() != namespace.item_count() {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    if names.len() != view.namespace_count() || total != view.item_count() {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}

/// Exercise exact original namespace/item spans, unique identities and qualified lookup.
///
/// Both ISO encoding targets receive the same input independently. Unknown draft
/// fields and wider valid 2021 tag encodings can intentionally produce different
/// acceptance; neither target is silently substituted for the other.
///
/// # Errors
/// Returns fixed byte-preservation, count, lookup or rejection-domain failures.
pub fn exercise_issuer_namespaces(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        match IssuerNameSpaces::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile) {
            Ok(view) => checked_view(&view, input)?,
            Err(error) => reject(error)?,
        }
    }
    Ok(())
}
