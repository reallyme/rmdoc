// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Edition-2 draft request binding and HPKE opening over independently assembled inputs.

#[path = "support/create_encrypted_exchange.rs"]
mod fixture;
use self::fixture::{
    DRAFT, FixedEntropy, MAX, PLAIN, TestError, group, make, wire_response, with_draft_request,
};
use codec_cbor::general::{LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};
use cose::containers::{OptionalKeyPolicy, PeerKeyUsage, inspect_peer_key};
use crypto_hpke::base_p256::{self, P256BaseSealed};
use mdoc_core::{
    BoundEncryptedDocuments, DocumentEncryptionErrorReason, DocumentRequestId, ErrorReason,
    ReaderError, ResponseWireErrorReason, UnverifiedDeviceResponse,
};
use mdoc_crypto::{DocumentOpenError, DocumentOpenErrorReason, DocumentResponseKey};

fn seal(
    key: &DocumentResponseKey,
    info: &[u8],
    plaintext: &[u8],
) -> Result<P256BaseSealed, TestError> {
    let public = inspect_peer_key(
        key.public_key_cbor(),
        PeerKeyUsage::HpkeRecipient,
        OptionalKeyPolicy::Cose,
    )?;
    Ok(base_p256::seal(public.public_material(), info, plaintext)?)
}

fn rejected<T>(result: Result<T, ReaderError>, expected: ErrorReason) {
    assert_eq!(result.err().map(ReaderError::reason), Some(expected));
}

#[test]
fn opens_exact_draft_transcript_and_retains_protected_original_document() -> Result<(), TestError> {
    let root = UnverifiedDeviceResponse::parse::<MAX>(PLAIN, DRAFT)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let doc_frame = frame_exact(
        doc.as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let plaintext = make(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("documents"),
        ValueRef::Array(&[ValueRef::Received(&doc_frame)]),
    )]))?;
    with_draft_request("doc", false, |key, request, session, info| {
        let sealed = seal(key, info, plaintext.as_bytes())?;
        let wire = wire_response(
            0,
            &[ValueRef::Map(&group(0, &sealed.enc, &sealed.ciphertext))],
        )?;
        let response =
            UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
        assert_eq!(response.encrypted_document_count(), 1);
        rejected(
            UnverifiedDeviceResponse::parse::<MAX>(wire.as_bytes(), DRAFT),
            ErrorReason::ResponseWire(ResponseWireErrorReason::UnsupportedEncryptedDocuments),
        );
        let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0)?;
        assert_eq!(binding.info(), info);
        assert_eq!(binding.group().request_id(), DocumentRequestId::new(0));
        let opened = key.open(&binding)?;
        assert!(core::ptr::eq(opened.binding(), &binding));
        let view = opened.view()?;
        assert_eq!(view.document_count(), 1);
        assert_eq!(view.as_encoded(), plaintext.as_bytes());
        assert_eq!(view.document_cbor_at(0)?, Some(doc.as_encoded()));
        assert!(view.document_cbor_at(1)?.is_none());
        Ok(())
    })
}

#[test]
fn rejects_wrong_context_recipient_group_and_tampered_ciphertext() -> Result<(), TestError> {
    with_draft_request("doc", false, |key, request, session, info| {
        let mut ciphertext = seal(key, info, b"\xa0")?;
        let last = ciphertext.ciphertext.last_mut().ok_or(TestError::Missing)?;
        *last ^= 1;
        for (id, sealed) in [
            (0, ciphertext),
            (0, seal(key, b"different context", b"\xa0")?),
        ] {
            let wire = wire_response(
                0,
                &[ValueRef::Map(&group(id, &sealed.enc, &sealed.ciphertext))],
            )?;
            let response =
                UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
            let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0)?;
            let other = DocumentResponseKey::generate(&mut FixedEntropy(6))?;
            assert_eq!(
                other.open(&binding).err().map(DocumentOpenError::reason),
                Some(DocumentOpenErrorReason::RecipientMismatch)
            );
            assert_eq!(
                key.open(&binding).err().map(DocumentOpenError::reason),
                Some(DocumentOpenErrorReason::AuthenticationFailed)
            );
        }

        let sealed = seal(key, info, b"\xa0")?;
        let wire = wire_response(
            0,
            &[ValueRef::Map(&group(1, &sealed.enc, &sealed.ciphertext))],
        )?;
        let response =
            UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
        rejected(
            BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0),
            ErrorReason::DocumentEncryption(DocumentEncryptionErrorReason::UnrequestedGroup),
        );
        Ok(())
    })
}

#[test]
fn rejects_wrong_wire_shapes_and_session_key_reuse() -> Result<(), TestError> {
    with_draft_request("doc", true, |key, request, session, info| {
        let sealed = seal(key, info, b"\xa0")?;
        let wire = wire_response(
            0,
            &[ValueRef::Map(&group(0, &sealed.enc, &sealed.ciphertext))],
        )?;
        let response =
            UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
        let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0)?;
        assert_eq!(
            key.open(&binding).err().map(DocumentOpenError::reason),
            Some(DocumentOpenErrorReason::SessionKeyReuse)
        );

        for (wire, expected) in [
            (
                wire_response(0, &[])?,
                ErrorReason::DocumentEncryption(DocumentEncryptionErrorReason::InvalidGroups),
            ),
            (
                wire_response(0, &[ValueRef::Map(&[])])?,
                ErrorReason::DocumentEncryption(DocumentEncryptionErrorReason::InvalidGroup),
            ),
            (
                wire_response(0, &[ValueRef::Map(&group(0, &[], &sealed.ciphertext))])?,
                ErrorReason::DocumentEncryption(
                    DocumentEncryptionErrorReason::InvalidEncapsulation,
                ),
            ),
            (
                wire_response(0, &[ValueRef::Map(&group(0, &sealed.enc, &[]))])?,
                ErrorReason::DocumentEncryption(DocumentEncryptionErrorReason::TruncatedCiphertext),
            ),
            (
                wire_response(
                    12,
                    &[ValueRef::Map(&group(0, &sealed.enc, &sealed.ciphertext))],
                )?,
                ErrorReason::ResponseWire(ResponseWireErrorReason::DocumentsWithErrorStatus),
            ),
        ] {
            rejected(
                UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes()),
                expected,
            );
        }
        Ok(())
    })
}

#[test]
fn rejects_invalid_document_plaintext_after_valid_hpke() -> Result<(), TestError> {
    with_draft_request("doc", false, |key, request, session, info| {
        for plaintext in [b"\x01".as_slice(), b"\xa1\x69documents\x80"] {
            let sealed = seal(key, info, plaintext)?;
            let wire = wire_response(
                0,
                &[ValueRef::Map(&group(0, &sealed.enc, &sealed.ciphertext))],
            )?;
            let response =
                UnverifiedDeviceResponse::parse_with_encrypted_documents::<MAX>(wire.as_bytes())?;
            let binding = BoundEncryptedDocuments::bind::<MAX>(request, &response, session, 0)?;
            assert_eq!(
                key.open(&binding).err().map(DocumentOpenError::reason),
                Some(DocumentOpenErrorReason::Wire(
                    DocumentEncryptionErrorReason::InvalidPlaintext.into()
                ))
            );
        }
        Ok(())
    })
}
