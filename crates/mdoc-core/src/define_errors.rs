// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit domain-error declarations shared by the wire models.

#[path = "define_device_authentication_error.rs"]
mod define_device_authentication_error;
#[path = "define_device_key_info_error.rs"]
mod define_device_key_info_error;
#[path = "define_device_namespaces_error.rs"]
mod define_device_namespaces_error;
#[path = "define_disclosure_match_error.rs"]
mod define_disclosure_match_error;
#[path = "define_document_encryption_error.rs"]
mod define_document_encryption_error;
#[path = "define_element_alternatives_error.rs"]
mod define_element_alternatives_error;
#[path = "define_engagement_error.rs"]
mod define_engagement_error;
#[path = "define_error.rs"]
mod define_error;
#[path = "define_handover_error.rs"]
mod define_handover_error;
#[path = "define_issuer_namespaces_error.rs"]
mod define_issuer_namespaces_error;
#[path = "define_key_authorization_error.rs"]
mod define_key_authorization_error;
#[path = "define_mso_error.rs"]
mod define_mso_error;
#[path = "define_reader_authentication_error.rs"]
mod define_reader_authentication_error;
#[path = "define_request_encoding_error.rs"]
mod define_request_encoding_error;
#[path = "define_request_error.rs"]
mod define_request_error;
#[path = "define_request_info_error.rs"]
mod define_request_info_error;
#[path = "define_request_plan_error.rs"]
mod define_request_plan_error;
#[path = "define_response_error_reason.rs"]
mod define_response_error_reason;
#[path = "define_response_wire_error.rs"]
mod define_response_wire_error;
#[path = "define_retrieval_error.rs"]
mod define_retrieval_error;
#[path = "define_session_setup_error.rs"]
mod define_session_setup_error;
#[path = "define_tag24_error.rs"]
mod define_tag24_error;
#[path = "define_value_digests_error.rs"]
mod define_value_digests_error;
#[path = "define_version_error.rs"]
mod define_version_error;
#[path = "define_wire_error.rs"]
mod define_wire_error;
#[path = "parse_data_handling_error.rs"]
mod parse_data_handling_error;

pub use self::{
    define_device_authentication_error::DeviceAuthenticationErrorReason,
    define_device_key_info_error::DeviceKeyInfoErrorReason,
    define_device_namespaces_error::DeviceNamespacesErrorReason,
    define_disclosure_match_error::DisclosureMatchErrorReason,
    define_document_encryption_error::DocumentEncryptionErrorReason,
    define_element_alternatives_error::ElementAlternativesErrorReason,
    define_engagement_error::{EngagementErrorReason, EngagementField},
    define_error::{ErrorReason, ReaderError},
    define_handover_error::HandoverErrorReason,
    define_issuer_namespaces_error::IssuerNamespacesErrorReason,
    define_key_authorization_error::KeyAuthorizationErrorReason,
    define_mso_error::{MsoErrorReason, MsoField},
    define_reader_authentication_error::ReaderAuthenticationErrorReason,
    define_request_encoding_error::RequestEncodingErrorReason,
    define_request_error::RequestErrorReason,
    define_request_info_error::RequestInfoErrorReason,
    define_request_plan_error::RequestPlanErrorReason,
    define_response_error_reason::ResponseErrorReason,
    define_response_wire_error::{ResponseField, ResponseWireErrorReason},
    define_retrieval_error::{RetrievalErrorReason, RetrievalField},
    define_session_setup_error::SessionSetupErrorReason,
    define_tag24_error::Tag24ErrorReason,
    define_value_digests_error::ValueDigestsErrorReason,
    define_version_error::VersionErrorReason,
    define_wire_error::{IssuerItemErrorReason, WireErrorReason},
    parse_data_handling_error::{DataHandlingErrorCode, DataHandlingErrorKind},
};
