// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded input, exact wire models and ownership boundaries for mdoc readers.
//!
//! Each model states its encoding and schema guarantees. Byte preservation and
//! schema validation do not establish document authenticity, trust or acceptance.
//!
//! Standards citations in this crate use `2021 x.y` for ISO/IEC 18013-5:2021 and
//! `DIS x.y` for the ISO/IEC DIS 18013-5 second-edition draft profile.

#![forbid(unsafe_code)]
// Production code uses checked arithmetic and `TryFrom` conversions; tests may
// use plain arithmetic on fixed fixtures.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::as_conversions)
)]

mod assemble_reader_authentication;
mod bind_encrypted_documents;
mod create_disclosure_inventory;
mod create_disclosure_request;
mod create_document_request_info;
mod create_request_alternatives;
mod create_request_information;
mod create_request_plan;
mod decode_encoding;
mod define_digest_algorithm;
mod define_disclosure_match;
mod define_document_errors;
mod define_element_error_namespace;
mod define_element_errors;
mod define_errors;
mod define_purpose_hints;
mod define_request_extensions;
mod define_response_status;
mod encode_device_authentication;
mod encode_device_request;
mod encode_document_request_info;
mod encode_encrypted_device_authentication;
mod encode_encryption_parameters;
mod encode_metadata_components;
mod encode_reader_authentication;
mod encode_request_components;
mod encode_request_info;
mod encode_transcript;
mod evaluate_disclosure_elements;
mod find_key_authorizations;
mod match_document_disclosures;
mod match_engagement_context;
mod match_key_authorizations;
mod match_mso_context;
mod match_response_context;
mod match_transcript;
mod parse_device_engagement;
mod parse_device_key_info;
mod parse_device_namespace;
mod parse_device_namespaces;
mod parse_device_response;
mod parse_element_alternatives;
mod parse_encrypted_documents;
mod parse_encrypted_plaintext;
mod parse_encryption_parameters;
mod parse_engagement_capabilities;
mod parse_engagement_legacy;
mod parse_engagement_qr;
mod parse_engagement_security;
mod parse_handover;
mod parse_identifiers;
mod parse_issuer_item;
mod parse_issuer_namespace;
mod parse_issuer_namespaces;
mod parse_key_authorizations;
mod parse_key_info;
mod parse_mso;
mod parse_mso_digest_namespace;
mod parse_mso_status;
mod parse_mso_status_reference;
mod parse_mso_validity;
mod parse_proximity_transcript;
mod parse_remote_transcript;
mod parse_response_device_signed;
mod parse_response_document;
mod parse_response_issuer_signed;
mod parse_retrieval_ble;
mod parse_retrieval_methods;
mod parse_retrieval_nfc;
mod parse_retrieval_options;
mod parse_session_establishment;
mod parse_session_reader_key;
mod parse_session_wire;
mod parse_tag24;
mod parse_value_digests;
mod parse_version;
mod protect_buffer;
mod validate_iso_cbor;
mod validate_response_consistency;

pub use self::{
    assemble_reader_authentication::{
        MAX_READER_AUTHENTICATION_ENTRIES, SignedReaderAuthentication,
        assemble_reader_authenticated_request,
    },
    bind_encrypted_documents::BoundEncryptedDocuments,
    create_disclosure_request::{
        DisclosureRequest, MAX_REQUEST_ELEMENTS, MAX_REQUEST_ELEMENTS_PER_NAMESPACE,
        MAX_REQUEST_NAMESPACES, RequestedElement, RequestedNamespace, RetentionIntent,
    },
    create_document_request_info::{
        DocumentRequestInfo, DocumentRequestOptions, MAX_REQUEST_ISSUER_IDENTIFIER_BYTES,
        MAX_REQUEST_ISSUER_IDENTIFIERS, RequestedIssuerIdentifier,
    },
    create_request_alternatives::{
        DocumentRequestId, DocumentSet, MAX_DOCUMENT_SET_REFERENCES, MAX_USE_CASE_DOCUMENT_SETS,
        RequestUseCase, StandardPurposeHint, UseCaseRequirement,
    },
    create_request_information::RequestInformation,
    create_request_plan::{
        DeviceRequestPlan, MAX_REQUEST_PLAN_DOCUMENTS, MAX_REQUEST_PLAN_ELEMENTS,
        MAX_REQUEST_PLAN_REFERENCES, MAX_REQUEST_PLAN_USE_CASES, RequestPlanProfile,
    },
    decode_encoding::decode_base64url,
    define_digest_algorithm::MsoDigestAlgorithm,
    define_disclosure_match::{
        DisclosureOrigin, ElementDisclosureDisposition, ElementDisclosureMatch,
        MAX_DISCLOSURE_MATCH_COMPARISONS, MAX_DISCLOSURE_MATCH_FIELDS, ReturnedDisclosure,
        UnverifiedDisclosureMatch,
    },
    define_document_errors::{
        DocumentErrorEntries, DocumentErrorEntry, DocumentErrors, MAX_DOCUMENT_ERRORS,
        MAX_DOCUMENT_ERRORS_ENCODED_BYTES,
    },
    define_element_error_namespace::{
        ElementErrorEntries, ElementErrorEntry, ElementErrorNamespace, ElementErrorNamespaces,
    },
    define_element_errors::{
        ElementErrors, MAX_ELEMENT_ERROR_NAMESPACES, MAX_ELEMENT_ERRORS,
        MAX_ELEMENT_ERRORS_ENCODED_BYTES, MAX_ELEMENT_ERRORS_PER_NAMESPACE,
    },
    define_errors::{
        DataHandlingErrorCode, DataHandlingErrorKind, DeviceAuthenticationErrorReason,
        DeviceKeyInfoErrorReason, DeviceNamespacesErrorReason, DisclosureMatchErrorReason,
        DocumentEncryptionErrorReason, ElementAlternativesErrorReason, EngagementErrorReason,
        EngagementField, ErrorReason, HandoverErrorReason, IssuerItemErrorReason,
        IssuerNamespacesErrorReason, KeyAuthorizationErrorReason, MsoErrorReason, MsoField,
        ReaderAuthenticationErrorReason, ReaderError, RequestEncodingErrorReason,
        RequestErrorReason, RequestInfoErrorReason, RequestPlanErrorReason, ResponseErrorReason,
        ResponseField, ResponseWireErrorReason, RetrievalErrorReason, RetrievalField,
        SessionSetupErrorReason, Tag24ErrorReason, ValueDigestsErrorReason, VersionErrorReason,
        WireErrorReason,
    },
    define_purpose_hints::{
        MAX_PURPOSE_CONTROLLER_BYTES, MAX_PURPOSE_HINTS, PurposeCode, PurposeHint, PurposeHintView,
    },
    define_request_extensions::{
        MAX_REQUEST_EXTENSION_KEY_BYTES, MAX_REQUEST_EXTENSION_TOTAL_BYTES,
        MAX_REQUEST_EXTENSION_VALUE_BYTES, MAX_REQUEST_EXTENSIONS, RequestExtension,
        RequestExtensions,
    },
    define_response_status::ResponseStatus,
    encode_device_authentication::{
        EncodedDeviceAuthentication, MAX_DEVICE_AUTHENTICATION_ENCODED_BYTES,
        encode_proximity_device_authentication, encode_remote_device_authentication,
    },
    encode_device_request::{
        EncodedDeviceRequest, MAX_DEVICE_REQUEST_ENCODED_BYTES, encode_device_request,
        encode_device_request_with_info,
    },
    encode_encrypted_device_authentication::{
        EncodedEncryptedDeviceAuthentication, encode_encrypted_device_authentication,
    },
    encode_encryption_parameters::encode_encryption_parameters,
    encode_reader_authentication::{
        EncodedReaderAuthentication, MAX_READER_AUTHENTICATION_ENCODED_BYTES,
        ReaderAuthenticationTarget, encode_proximity_reader_authentication,
    },
    encode_transcript::{EncodedProximityTranscript, encode_proximity_transcript},
    find_key_authorizations::KeyAuthorizationScope,
    match_document_disclosures::match_document_disclosures,
    match_engagement_context::{ProximityEngagementContext, match_proximity_engagement},
    match_key_authorizations::{DeviceKeyAuthorizationMatch, match_device_key_authorizations},
    match_mso_context::{MsoDocumentContext, match_mso_document_context},
    match_response_context::{ResponseVersionContext, match_response_versions},
    match_transcript::{
        ProximityTranscriptMatch, SessionEstablishmentKeyMatch, match_proximity_transcript,
        match_session_establishment_key,
    },
    parse_device_engagement::{
        MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES, MAX_ENGAGEMENT_ORIGINS, UnverifiedDeviceEngagement,
    },
    parse_device_key_info::{MAX_DEVICE_KEY_INFO_ENCODED_BYTES, UnverifiedDeviceKeyInfo},
    parse_device_namespace::{
        DeviceElementsIter, DeviceNamespace, DeviceNamespacesIter, DeviceSignedElement,
    },
    parse_device_namespaces::{
        DeviceNameSpacesBytes, MAX_DEVICE_ELEMENTS, MAX_DEVICE_ELEMENTS_PER_NAMESPACE,
        MAX_DEVICE_NAMESPACES, MAX_DEVICE_NAMESPACES_ENCODED_BYTES,
    },
    parse_device_response::{
        MAX_DEVICE_RESPONSE_ENCODED_BYTES, MAX_RESPONSE_DOCUMENTS, UnverifiedDeviceResponse,
    },
    parse_element_alternatives::{
        DocumentElementAlternatives, ElementAlternativeRule, ElementAlternativeSet,
        ElementReference, MAX_ALTERNATIVE_SET_ELEMENTS, MAX_DOCUMENT_ALTERNATIVE_REFERENCES,
        MAX_DOCUMENT_ALTERNATIVE_RULES, MAX_ELEMENT_ALTERNATIVE_SETS,
    },
    parse_encrypted_documents::{MAX_ENCRYPTED_DOCUMENT_GROUPS, UnverifiedEncryptedDocuments},
    parse_encrypted_plaintext::UnverifiedEncryptedPlaintext,
    parse_encryption_parameters::{EncryptionParametersBytes, MAX_ENCRYPTION_PARAMETERS_BYTES},
    parse_engagement_capabilities::DraftEngagementCapabilities,
    parse_engagement_qr::QrDeviceEngagement,
    parse_engagement_security::{
        EngagementCipherSuiteHint, MAX_ENGAGEMENT_SECURITY_ENCODED_BYTES,
        UnverifiedEngagementSecurity,
    },
    parse_handover::{
        EncodedHandover, HandoverCapture, MAX_HANDOVER_ENCODED_BYTES, MAX_HANDOVER_MESSAGE_BYTES,
        ProximityHandover, ProximityHandoverMethod,
    },
    parse_identifiers::{
        BorrowedDocumentType, BorrowedElementIdentifier, BorrowedNamespace, DocumentType,
        ElementIdentifier, MAX_IDENTIFIER_BYTES, Namespace,
    },
    parse_issuer_item::{
        DigestId, IssuerSignedItemBytes, MAX_ISO_DIGEST_ID, MIN_ISSUER_RANDOM_BYTES,
    },
    parse_issuer_namespace::{IssuerNamespace, IssuerNamespaceItems, IssuerNamespacesIter},
    parse_issuer_namespaces::{
        IssuerNameSpaces, MAX_ISSUER_ITEMS, MAX_ISSUER_ITEMS_PER_NAMESPACE, MAX_ISSUER_NAMESPACES,
        MAX_ISSUER_NAMESPACES_ENCODED_BYTES,
    },
    parse_key_authorizations::{
        KeyAuthorizations, MAX_KEY_AUTHORIZATION_ELEMENTS,
        MAX_KEY_AUTHORIZATION_ELEMENTS_PER_NAMESPACE, MAX_KEY_AUTHORIZATION_NAMESPACES,
        MAX_KEY_AUTHORIZATIONS_ENCODED_BYTES,
    },
    parse_key_info::{
        KeyInfo, KeyInfoEntries, KeyInfoEntry, KeyInfoLabelKind, MAX_KEY_INFO_ENCODED_BYTES,
        MAX_KEY_INFO_ENTRIES,
    },
    parse_mso::{MAX_MSO_ENCODED_BYTES, UnverifiedMso},
    parse_mso_digest_namespace::{
        MsoDigestEntries, MsoDigestEntry, MsoDigestNamespace, MsoDigestNamespaces,
    },
    parse_mso_status::UnverifiedMsoStatus,
    parse_mso_status_reference::{
        UnverifiedIdentifierListReference, UnverifiedStatusListReference,
    },
    parse_mso_validity::{
        MAX_MSO_VALIDITY_ENCODED_BYTES, UnverifiedMsoTimestamp, UnverifiedMsoValidityInfo,
    },
    parse_proximity_transcript::{
        MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES, UnverifiedProximityTranscript,
        UnverifiedProximityTranscriptBytes,
    },
    parse_remote_transcript::{ExpectedRemoteTranscript, RemotePresentationProfile},
    parse_response_device_signed::{
        DeviceAuthenticationKind, UnverifiedResponseDeviceAuth, UnverifiedResponseDeviceSigned,
    },
    parse_response_document::{ResponseDocument, ResponseDocuments},
    parse_response_issuer_signed::UnverifiedResponseIssuerSigned,
    parse_retrieval_ble::{BleAddressType, BleRetrievalOptions},
    parse_retrieval_methods::{
        DeviceRetrievalMethod, DeviceRetrievalMethods, MAX_RETRIEVAL_METHODS,
        MAX_RETRIEVAL_METHODS_ENCODED_BYTES, RetrievalMethods, RetrievalOptions,
        UnsupportedRetrievalReason,
    },
    parse_retrieval_nfc::{
        MAX_NFC_COMMAND_DATA_BYTES, MAX_NFC_RESPONSE_DATA_BYTES, MIN_NFC_COMMAND_DATA_BYTES,
        MIN_NFC_RESPONSE_DATA_BYTES, NfcRetrievalOptions,
    },
    parse_session_establishment::{
        MAX_SESSION_ESTABLISHMENT_ENCODED_BYTES, UnverifiedSessionEstablishment,
    },
    parse_session_reader_key::{MAX_READER_KEY_ENCODED_BYTES, UnverifiedReaderKeyBytes},
    parse_session_wire::{SessionData, SessionStatus, SessionStatusKind, SessionWireErrorReason},
    parse_tag24::{MAX_TAG24_ENCODED_BYTES, Tag24Bytes},
    parse_value_digests::{
        MAX_VALUE_DIGEST_NAMESPACES, MAX_VALUE_DIGESTS, MAX_VALUE_DIGESTS_ENCODED_BYTES,
        MAX_VALUE_DIGESTS_PER_NAMESPACE, ValueDigests,
    },
    parse_version::{MAX_VERSION_TEXT_BYTES, ProtocolVersion},
    protect_buffer::SensitiveBytes,
    validate_iso_cbor::{IsoEncodingProfile, validate_iso_value},
};
