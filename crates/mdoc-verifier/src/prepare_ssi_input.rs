// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{SsiInputErrorReason, VerificationError};
use mdoc_core::ResponseDocument;
use ssi_mdoc::{MdocIssuerSignedDocument, decode_mdoc_issuer_signed_cbor};
use zeroize::ZeroizeOnDrop;

/// Protected shared-format input tied to the actual received response document.
/// This is preparation for existing SSI verification APIs, not authentication,
/// issuer trust, validity, device proof, disclosure completeness or acceptance.
/// The shared model clears its owned document/issuer/item data on drop; original
/// borrowed data stays under its caller's protected owner. Caller-created clones
/// of the shared model remain that caller's protection/destruction responsibility.
///
/// The input cannot escape its actual document object:
/// ```compile_fail
/// use mdoc_core::{ErrorReason, ReaderError, UnverifiedDeviceResponse};
/// use mdoc_verifier::{SsiIssuerInput, VerificationError, prepare_ssi_issuer_input};
/// fn invalid_input<'a>(
///     response: &'a UnverifiedDeviceResponse<'a>,
/// ) -> Result<SsiIssuerInput<'a>, VerificationError> {
///     let document = response
///         .document_at(0)?
///         .ok_or(ReaderError::from(ErrorReason::InvalidByteRange))?;
///     prepare_ssi_issuer_input(&document)
/// }
/// ```
pub struct SsiIssuerInput<'a> {
    document: &'a ResponseDocument<'a>,
    shared: MdocIssuerSignedDocument,
}
// MdocIssuerSignedDocument clears docType; its IssuerSigned and item
// destructors clear namespace names, item payloads and issuerAuth on every exit.
impl ZeroizeOnDrop for SsiIssuerInput<'_> {}

/// Decode the original issuer container through SSI and prove its exact mapping.
/// No local CBOR/COSE decoder or signature/trust implementation is introduced.
///
/// # Errors
/// Returns fixed shared-decoder, unsupported-representation, mapping or wire reasons.
pub fn prepare_ssi_issuer_input<'a>(
    document: &'a ResponseDocument<'a>,
) -> Result<SsiIssuerInput<'a>, VerificationError> {
    let issuer = document.issuer_signed();
    // 2021 9.1.2.5 / DIS 12.3.5 hash the complete received item.
    // SSI retains original wrapper headers; prove that association below instead
    // of reconstructing bytes or rejecting a permitted 2021 representation.
    let shared =
        decode_mdoc_issuer_signed_cbor(issuer.as_encoded(), document.document_type().as_str())
            .map_err(|_| SsiInputErrorReason::SharedDecodeRejected)?;
    if !crypto_constant_time::ct_eq(
        shared.doc_type.as_bytes(),
        document.document_type().as_str().as_bytes(),
    ) {
        return Err(SsiInputErrorReason::DocumentTypeMismatch.into());
    }
    if !crypto_constant_time::ct_eq(
        &shared.issuer_signed.issuer_auth,
        issuer.unverified_issuer_auth_cbor(),
    ) {
        return Err(SsiInputErrorReason::IssuerAuthMismatch.into());
    }
    match (
        issuer.namespaces(),
        shared.issuer_signed.name_spaces.as_ref(),
    ) {
        (None, None) => {}
        (Some(original), Some(owned)) => {
            if original.namespace_count() != owned.len() {
                return Err(SsiInputErrorReason::NamespaceCountMismatch.into());
            }
            for namespace in original.namespaces()? {
                let namespace = namespace?;
                let items = owned
                    .get(namespace.name().as_str())
                    .ok_or(SsiInputErrorReason::MissingNamespace)?;
                if namespace.item_count() != items.len() {
                    return Err(SsiInputErrorReason::ItemCountMismatch.into());
                }
                let mut position = 0_usize;
                for item in namespace.items()? {
                    let item = item?;
                    let mapped = items
                        .get(position)
                        .ok_or(SsiInputErrorReason::ItemCountMismatch)?;
                    if mapped.tag != ssi_mdoc::ENCODED_CBOR_DATA_ITEM_TAG {
                        return Err(SsiInputErrorReason::ItemTagMismatch.into());
                    }
                    if !mapped.received_cbor().is_some_and(|received| {
                        crypto_constant_time::ct_eq(received, item.as_encoded())
                    }) {
                        return Err(SsiInputErrorReason::UnsupportedIssuerItemWrapper.into());
                    }
                    if !crypto_constant_time::ct_eq(&mapped.bstr, item.as_payload()) {
                        return Err(SsiInputErrorReason::ItemPayloadMismatch.into());
                    }
                    position = position
                        .checked_add(1)
                        .ok_or(SsiInputErrorReason::LengthOverflow)?;
                }
            }
        }
        _ => return Err(SsiInputErrorReason::NamespacePresenceMismatch.into()),
    }
    Ok(SsiIssuerInput { document, shared })
}
impl<'a> SsiIssuerInput<'a> {
    /// Borrow the actual received document, retaining response position/context.
    #[must_use]
    pub const fn document(&self) -> &'a ResponseDocument<'a> {
        self.document
    }
    /// Borrow immutable prepared input for existing SSI verification services.
    /// A caller may not replace verification with input-preparation success.
    #[must_use]
    pub const fn ssi_document(&self) -> &MdocIssuerSignedDocument {
        &self.shared
    }
}
impl core::fmt::Debug for SsiIssuerInput<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiIssuerInput(REDACTED)")
    }
}
