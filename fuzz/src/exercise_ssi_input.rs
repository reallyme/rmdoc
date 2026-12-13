// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES, exercise_device_response};
use mdoc_core::{IsoEncodingProfile, ResponseDocument, UnverifiedDeviceResponse};
use mdoc_verifier::{SsiInputErrorReason, VerificationErrorReason, prepare_ssi_issuer_input};

const ENCODED_CBOR_TAG: u64 = 24;

fn checked(document: &ResponseDocument<'_>) -> Result<(), InvariantError> {
    match prepare_ssi_issuer_input(document) {
        Ok(input) => {
            if !core::ptr::eq(input.document(), document)
                || input.ssi_document().doc_type != document.document_type().as_str()
                || input.ssi_document().issuer_signed.issuer_auth
                    != document.issuer_signed().unverified_issuer_auth_cbor()
            {
                return Err(InvariantReason::BytePreservation.into());
            }
            let original = document.issuer_signed();
            match (
                original.namespaces(),
                input.ssi_document().issuer_signed.name_spaces.as_ref(),
            ) {
                (None, None) => {}
                (Some(received), Some(owned)) => {
                    if received.namespace_count() != owned.len() {
                        return Err(InvariantReason::BytePreservation.into());
                    }
                    for namespace in received
                        .namespaces()
                        .map_err(|_| InvariantReason::ProviderFailure)?
                    {
                        let namespace = namespace.map_err(|_| InvariantReason::ProviderFailure)?;
                        let shared = owned
                            .get(namespace.name().as_str())
                            .ok_or(InvariantReason::BytePreservation)?;
                        if namespace.item_count() != shared.len() {
                            return Err(InvariantReason::BytePreservation.into());
                        }
                        for (item, mapped) in namespace
                            .items()
                            .map_err(|_| InvariantReason::ProviderFailure)?
                            .zip(shared)
                        {
                            let item = item.map_err(|_| InvariantReason::ProviderFailure)?;
                            if mapped.tag != ENCODED_CBOR_TAG || mapped.bstr != item.as_payload() {
                                return Err(InvariantReason::BytePreservation.into());
                            }
                        }
                    }
                }
                _ => return Err(InvariantReason::BytePreservation.into()),
            }
        }
        Err(error) => match error.reason() {
            VerificationErrorReason::SsiInput(
                SsiInputErrorReason::SharedDecodeRejected
                | SsiInputErrorReason::UnsupportedIssuerItemWrapper
                | SsiInputErrorReason::IssuerAuthMismatch,
            ) => {}
            _ => return Err(InvariantReason::ProviderFailure.into()),
        },
    }
    Ok(())
}

/// Exercise protected SSI input preparation from actual received documents.
/// Shared decoder rejection and explicit representation limitations are valid
/// outcomes; a successful mapping never asserts issuer authentication or trust.
///
/// # Errors
/// Returns fixed mapping, parent association or unexpected-rejection failures.
pub fn exercise_ssi_input(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    exercise_device_response(input)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        // The response oracle above already checks every wire rejection domain.
        if let Ok(response) =
            UnverifiedDeviceResponse::parse::<MAX_FUZZ_INPUT_BYTES>(input, profile)
            && let Some(documents) = response
                .documents()
                .map_err(|_| InvariantReason::ProviderFailure)?
        {
            for document in documents {
                checked(&document.map_err(|_| InvariantReason::ProviderFailure)?)?;
            }
        }
    }
    Ok(())
}
