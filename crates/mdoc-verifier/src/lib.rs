// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact-input reader composition, including unverified batch/use-case coverage.
//!
//! Original authenticated MSO ownership and actual-source content bindings are
//! separate from device proof, session freshness and final document acceptance.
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

#[cfg(any(feature = "native", feature = "wasm"))]
mod authenticate_request_coverage;
#[cfg(any(feature = "native", feature = "wasm"))]
mod authenticate_request_documents;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_authenticated_coverage;
mod define_authenticated_coverage_error;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_authenticated_documents;
mod define_error;
mod define_mso_binding_error;
mod define_ssi_input_error;
mod prepare_ssi_input;
mod verify_issuer_digests;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_request_issuer_filters;

#[cfg(any(feature = "native", feature = "wasm"))]
pub use authenticate_request_coverage::with_authenticated_request_coverage;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use authenticate_request_documents::with_authenticated_request_documents;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_authenticated_coverage::{
    AuthenticatedRequestAssociation, AuthenticatedRequestCoverage, IssuerFilterAssessment,
    RequestAuthenticationPolicy, RequestIssuerPolicy,
};
pub use define_authenticated_coverage_error::AuthenticatedCoverageErrorReason;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_authenticated_documents::{
    AuthenticatedDocumentAssociation, AuthenticatedRequestDocuments,
};
pub use define_error::{VerificationError, VerificationErrorReason};
pub use define_mso_binding_error::MsoBindingErrorReason;
pub use define_ssi_input_error::SsiInputErrorReason;
pub use prepare_ssi_input::{SsiIssuerInput, prepare_ssi_issuer_input};
pub use verify_issuer_digests::{IssuerDigestIntegrity, verify_issuer_digests};

#[cfg(any(feature = "native", feature = "wasm"))]
mod authenticate_ssi_issuer;
#[cfg(any(feature = "native", feature = "wasm"))]
mod authenticate_ssi_trust;
#[cfg(any(feature = "native", feature = "wasm"))]
mod bind_ssi_content;
#[cfg(any(feature = "native", feature = "wasm"))]
mod bind_ssi_mso;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use authenticate_ssi_issuer::{SsiAuthenticatedIssuer, authenticate_ssi_issuer_input};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use authenticate_ssi_trust::authenticate_ssi_issuer_with_trust;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use bind_ssi_content::{SsiMsoContentBindings, verify_ssi_mso_content_bindings};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use bind_ssi_mso::{SsiAuthenticatedMso, SsiAuthenticatedMsoView, bind_ssi_authenticated_mso};

mod create_use_case_selection;
mod define_request_coverage;
mod define_request_coverage_error;
mod define_request_coverage_policy;
mod evaluate_request_coverage;
mod evaluate_request_documents;
mod validate_request_associations;
pub use create_use_case_selection::UseCaseSelection;
pub use define_request_coverage::{RequestDocumentCoverage, UnverifiedRequestCoverage};
pub use define_request_coverage_error::RequestCoverageErrorReason;
pub use define_request_coverage_policy::{
    DocumentCoverageDisposition, MAX_REQUEST_COVERAGE_ASSOCIATIONS,
    MAX_REQUEST_COVERAGE_SELECTIONS, RequestCoverageDisposition, RequestCoveragePolicy,
    ResponseReusePolicy, ResponseSizeAssessment, UnspecifiedMultiplicity,
};
pub use evaluate_request_coverage::evaluate_request_coverage;

mod define_device_signature_error;
pub use define_device_signature_error::DeviceSignatureErrorReason;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_ssi_device_signature;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_ssi_device_signature::{SsiDeviceSignature, verify_ssi_device_signature};

#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_encrypted_device_signature;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_encrypted_device_signature::{
    SsiEncryptedDeviceSignature, verify_ssi_encrypted_device_signature,
};

#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_encrypted_document;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_encrypted_document::{
    DeviceSignatureVerification, EncryptedDocumentVerification, EncryptedIssuerVerification,
    IssuerVerification, with_verified_encrypted_document,
};

#[cfg(any(feature = "native", feature = "wasm"))]
mod evaluate_opened_request_coverage;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use evaluate_opened_request_coverage::{
    OpenedRequestCoverage, evaluate_opened_request_coverage,
};

mod define_device_mac_error;
pub use define_device_mac_error::DeviceMacErrorReason;
#[cfg(any(feature = "native", feature = "wasm"))]
mod derive_device_mac;
#[cfg(any(feature = "native", feature = "wasm"))]
mod validate_device_mac_profile;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_encrypted_device_mac;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_encrypted_device_mac::{SsiEncryptedDeviceMac, with_verified_encrypted_device_mac};

#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_proximity_document;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_proximity_document::{
    ProximityDocumentVerification, with_verified_proximity_document,
};

#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_remote_document;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_remote_document::with_verified_remote_document;

#[cfg(any(feature = "native", feature = "wasm"))]
mod authenticate_remote_documents;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_remote_authentication;
#[cfg(any(feature = "native", feature = "wasm"))]
mod stage_issuer_documents;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use authenticate_remote_documents::with_authenticated_remote_documents;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_remote_authentication::{
    AuthenticatedRemoteDocumentAssociation, AuthenticatedRemoteDocuments,
    RemoteRequestAuthenticationPolicy,
};
