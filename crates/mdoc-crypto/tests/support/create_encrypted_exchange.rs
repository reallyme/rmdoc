// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use crypto_hpke::base_p256::P256BaseError;
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentRequestInfo,
    DocumentRequestOptions, DocumentType, ElementIdentifier, EncodedDeviceRequest,
    EncodedProximityTranscript, EncryptionParametersBytes, HandoverCapture, IsoEncodingProfile,
    Namespace, ProximityHandoverMethod, ReaderError, RequestInformation, RequestPlanProfile,
    RequestedElement, RequestedNamespace, RetentionIntent, UnverifiedProximityTranscript,
    UnverifiedReaderKeyBytes, encode_device_request_with_info, encode_encryption_parameters,
    encode_proximity_transcript, match_proximity_engagement,
};
use mdoc_crypto::{
    CryptoError, DocumentOpenError, DocumentResponseKey, EntropySource, P256_SCALAR_BYTES,
};
use thiserror::Error;

pub(super) const DRAFT: IsoEncodingProfile = IsoEncodingProfile::Edition2Draft;
pub(super) const MAX: usize = 8192;
const QR: &[u8] = include_bytes!("../../../../fuzz/seeds/session_setup/public-raw");
pub(super) const PLAIN: &[u8] =
    include_bytes!("../../../../fuzz/seeds/device_response/signature-document");

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic CBOR failed")]
    Cbor(#[from] codec_cbor::general::CborError),
    #[error("synthetic COSE key failed")]
    Cose(#[from] cose::CoseError),
    #[error("reader wire boundary failed")]
    Reader(#[from] ReaderError),
    #[error("reader HPKE boundary failed")]
    Open(#[from] DocumentOpenError),
    #[error("synthetic holder HPKE failed")]
    Hpke(#[from] P256BaseError),
    #[error("synthetic fixture is missing a component")]
    Missing,
}

pub(super) struct FixedEntropy(pub(super) u8);
impl EntropySource for FixedEntropy {
    fn fill_candidate(&mut self, target: &mut [u8; P256_SCALAR_BYTES]) -> Result<(), CryptoError> {
        target.fill(self.0);
        Ok(())
    }
}

pub(super) fn make(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(value, Profile::preferred(), Limits::default())?)
}

pub(super) fn wire_response<const N: usize>(
    status: u64,
    groups: &[ValueRef<'_>; N],
) -> Result<EncodedCbor, TestError> {
    make(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(status)),
        MapEntry::new(
            ValueRef::Text("encryptedDocuments"),
            ValueRef::Array(groups),
        ),
    ]))
}

pub(super) fn group<'a>(id: u64, enc: &'a [u8], ciphertext: &'a [u8]) -> [MapEntry<'a>; 3] {
    [
        MapEntry::new(ValueRef::Text("enc"), ValueRef::Bytes(enc)),
        MapEntry::new(ValueRef::Text("cipherText"), ValueRef::Bytes(ciphertext)),
        MapEntry::new(ValueRef::Text("docRequestID"), ValueRef::Unsigned(id)),
    ]
}

pub(super) fn with_draft_request(
    doc_type: &str,
    reuse_session_key: bool,
    run: impl FnOnce(
        &DocumentResponseKey,
        &EncodedDeviceRequest<'_>,
        &EncodedProximityTranscript<'_>,
        &[u8],
    ) -> Result<(), TestError>,
) -> Result<(), TestError> {
    with_draft_request_for(doc_type, reuse_session_key, "family_name", 1, run)?
}

pub(super) fn with_draft_request_for<R>(
    doc_type: &str,
    reuse_session_key: bool,
    element: &str,
    document_count: usize,
    run: impl FnOnce(
        &DocumentResponseKey,
        &EncodedDeviceRequest<'_>,
        &EncodedProximityTranscript<'_>,
        &[u8],
    ) -> R,
) -> Result<R, TestError> {
    let recipient = DocumentResponseKey::generate(&mut FixedEntropy(5))?;
    let encoded_parameters =
        encode_encryption_parameters(recipient.public_key_cbor(), Some(b"request"))?;
    let parameters = EncryptionParametersBytes::parse::<MAX>(encoded_parameters.as_bytes())?;
    assert_eq!(parameters.recipient_key_cbor(), recipient.public_key_cbor());
    assert_eq!(parameters.nonce(), Some(b"request".as_slice()));

    let doc_type = DocumentType::new(doc_type)?;
    let ns = Namespace::new("n")?;
    let element = ElementIdentifier::new(element)?;
    let elements = [RequestedElement::new(
        &element,
        RetentionIntent::TransactionOnly,
    )];
    let namespaces = [RequestedNamespace::new(&ns, &elements)?];
    let documents = [
        DisclosureRequest::new(&doc_type, &namespaces)?,
        DisclosureRequest::new(&doc_type, &namespaces)?,
    ];
    let documents = documents.get(..document_count).ok_or(TestError::Missing)?;
    let plan = DeviceRequestPlan::new(RequestPlanProfile::Edition2Draft, documents, None)?;
    let docs = [DocumentRequestInfo::with_response_encryption(
        &plan,
        DocumentRequestId::new(0),
        DocumentRequestOptions::default(),
        &parameters,
    )?];
    let information = RequestInformation::new(&plan, &docs, None)?;
    let request = encode_device_request_with_info::<MAX>(&information)?;
    assert!(
        request
            .as_encoded()
            .windows(parameters.as_encoded().len())
            .any(|window| window == parameters.as_encoded())
    );

    let fixture =
        UnverifiedProximityTranscript::parse::<MAX>(QR, ProximityHandoverMethod::Qr, DRAFT)?;
    let capture = HandoverCapture::qr();
    let handover = capture.encode::<MAX>()?;
    let handover = handover.view(DRAFT)?;
    let matched = match_proximity_engagement(fixture.engagement(), &capture, &handover)?;
    let alternate_reader_key = make(&ValueRef::Tag(
        24,
        &ValueRef::Bytes(recipient.public_key_cbor()),
    ))?;
    let reader_key = if reuse_session_key {
        UnverifiedReaderKeyBytes::parse::<MAX>(alternate_reader_key.as_bytes(), DRAFT)?
    } else {
        UnverifiedReaderKeyBytes::parse::<MAX>(fixture.reader_key().as_encoded(), DRAFT)?
    };
    let session = encode_proximity_transcript::<MAX>(&matched, &reader_key)?;

    // Independently specify the holder's info with the two tagged elements
    // directly adjacent in the unwrapped array. Neither is reserialized from a
    // mathematical key or bound to the active session's reader key.
    let engagement = fixture.engagement().as_encoded();
    let param_payload = mdoc_core::Tag24Bytes::parse::<MAX>(parameters.as_encoded())?;
    let info = make(&ValueRef::Array(&[
        ValueRef::Tag(24, &ValueRef::Bytes(engagement)),
        ValueRef::Tag(24, &ValueRef::Bytes(param_payload.as_payload())),
        ValueRef::Null,
    ]))?;
    Ok(run(&recipient, &request, &session, info.as_bytes()))
}
