// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Permanent fallible test oracles for the reader's implemented foundations.
//!
//! These checks supplement standards vectors. They are test infrastructure,
//! contain no protocol implementation, and do not establish ISO conformance.

#![forbid(unsafe_code)]

mod create_batch_issuer;
mod define_errors;
mod exercise_authenticated_coverage;
mod exercise_base64url;
mod exercise_batch_acceptance;
mod exercise_ble_plan;
mod exercise_bounded_bytes;
mod exercise_certificate_details;
mod exercise_device_authentication;
mod exercise_device_engagement;
mod exercise_device_key_info;
mod exercise_device_namespaces;
mod exercise_device_response;
mod exercise_digest_bytes;
mod exercise_disclosure_match;
mod exercise_document_signer_fields;
mod exercise_element_alternatives;
mod exercise_handover;
mod exercise_iaca_link;
mod exercise_issuer_certificate;
mod exercise_issuer_integrity;
mod exercise_issuer_items;
mod exercise_issuer_namespaces;
mod exercise_issuer_trust;
mod exercise_key_authorizations;
mod exercise_mac0_verify;
mod exercise_mdl_age_binding;
mod exercise_mdl_attributes;
mod exercise_mdl_policy;
mod exercise_mdl_regional;
mod exercise_mdoc_exchange;
mod exercise_mso;
mod exercise_p256_points;
mod exercise_proximity_nfc;
mod exercise_reader_authentication;
mod exercise_reader_cipher;
mod exercise_reader_credential;
mod exercise_reader_services;
mod exercise_reader_session;
mod exercise_request_coverage;
mod exercise_request_encoding;
mod exercise_request_information;
mod exercise_request_plan;
mod exercise_request_selection;
mod exercise_response_errors;
mod exercise_retrieval_methods;
mod exercise_session_setup;
mod exercise_session_wire;
mod exercise_ssi_input;
mod exercise_ssi_mso;
mod exercise_tag24_bytes;
mod exercise_transport_selection;
mod exercise_value_digests;
mod exercise_version_text;
mod verify_borrowed_span;

pub use define_errors::{InvariantError, InvariantReason};
pub use exercise_base64url::exercise_base64url;
pub use exercise_ble_plan::exercise_ble_plan;
pub use exercise_bounded_bytes::exercise_bounded_bytes;
pub use exercise_certificate_details::{
    CertificateDetailsOracleOutcome, exercise_certificate_details,
};
pub use exercise_device_authentication::exercise_device_authentication;
pub use exercise_device_engagement::exercise_device_engagement;
pub use exercise_device_key_info::exercise_device_key_info;
pub use exercise_device_namespaces::exercise_device_namespaces;
pub use exercise_device_response::exercise_device_response;
pub use exercise_digest_bytes::exercise_digest;
pub use exercise_disclosure_match::exercise_disclosure_match;
pub use exercise_document_signer_fields::exercise_document_signer_fields;
pub use exercise_element_alternatives::exercise_element_alternatives;
pub use exercise_handover::exercise_handover;
pub use exercise_iaca_link::exercise_iaca_link;
pub use exercise_issuer_certificate::{
    IssuerCertificateOracleOutcome, exercise_issuer_certificate,
};
pub use exercise_issuer_integrity::exercise_issuer_integrity;
pub use exercise_issuer_items::exercise_issuer_items;
pub use exercise_issuer_namespaces::exercise_issuer_namespaces;
pub use exercise_issuer_trust::exercise_issuer_trust;
pub use exercise_key_authorizations::exercise_key_authorizations;
pub use exercise_mac0_verify::exercise_mac0;
pub use exercise_mdl_age_binding::exercise_mdl_age_binding;
pub use exercise_mdl_attributes::exercise_mdl_attributes;
pub use exercise_mdl_policy::exercise_mdl_policy;
pub use exercise_mdl_regional::exercise_mdl_regional;
pub use exercise_mdoc_exchange::exercise_mdoc_exchange;
pub use exercise_mso::exercise_mso;
pub use exercise_p256_points::exercise_p256_points;
pub use exercise_proximity_nfc::exercise_proximity_nfc;
pub use exercise_reader_authentication::exercise_reader_authentication;
pub use exercise_reader_cipher::exercise_reader_cipher;
pub use exercise_reader_credential::exercise_reader_credential;
pub use exercise_reader_services::exercise_reader_services;
pub use exercise_reader_session::exercise_reader_session;
pub use exercise_request_coverage::exercise_request_coverage;
pub use exercise_request_information::exercise_request_information;
pub use exercise_request_plan::exercise_request_plan;
pub use exercise_request_selection::exercise_request_selection;
pub use exercise_response_errors::exercise_response_errors;
pub use exercise_retrieval_methods::exercise_retrieval_methods;
pub use exercise_session_setup::exercise_session_setup;
pub use exercise_session_wire::exercise_session_wire;
pub use exercise_ssi_input::exercise_ssi_input;
pub use exercise_ssi_mso::exercise_ssi_mso;
pub use exercise_tag24_bytes::exercise_tag24_bytes;
pub use exercise_transport_selection::exercise_transport_selection;
pub use exercise_value_digests::exercise_value_digests;
pub use exercise_version_text::exercise_version_text;

mod define_constants;
pub use define_constants::{MAX_FUZZ_INPUT_BYTES, MAX_OWNED_BYTES};

mod exercise_profile_age_binding;

mod exercise_device_signature;

pub use exercise_authenticated_coverage::exercise_authenticated_coverage;

pub use exercise_batch_acceptance::exercise_batch_acceptance;

mod exercise_sdk_batch;
pub use exercise_sdk_batch::exercise_sdk_batch;

mod exercise_deployment;
pub use exercise_deployment::exercise_deployment;
