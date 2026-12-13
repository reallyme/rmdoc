// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed mDL interpretation over exact borrowed ISO mdoc data.
//! Parsing and profile compatibility are distinct from authentication and trust.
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

mod define_error;
mod define_values;
mod evaluate_age;
mod parse_aamva;
mod parse_attribute;
mod parse_dates;
mod parse_document;
mod parse_domestic;
mod parse_european;
mod parse_field;
mod parse_privileges;
mod parse_regional_document;
mod parse_wire;
mod validate_request_policy;

pub use define_error::{MdlError, MdlErrorReason};
pub use define_values::{MdlBytes, MdlCountry, MdlFlag, MdlText, MdlUnsigned};
pub use evaluate_age::{AgeAttestation, AgeConclusion, evaluate_age_attestations};
pub use parse_aamva::{AamvaAttribute, AamvaAttributeValue, ParsedAamvaAttribute};
pub use parse_attribute::{IsoAttributeValue, ParsedIsoAttribute};
pub use parse_dates::{MdlDate, MdlDateKind};
pub use parse_document::{DisclosedIsoAttribute, MdlDocument, SignedAttributeSource};
pub use parse_domestic::{
    DomesticDrivingPrivilege, DomesticDrivingPrivileges, DomesticPrivilegesIter,
    DomesticVehicleClass, DomesticVehicleCode, DomesticVehicleCodes, DomesticVehicleCodesIter,
};
pub use parse_european::{
    EuAttributeValue, EuDrivingPrivileges, EuVehicleCategory, ParsedEuAttribute,
};
pub use parse_field::IsoAttribute;
pub use parse_privileges::{
    DrivingPrivilege, DrivingPrivileges, DrivingPrivilegesIter, PrivilegeCode, PrivilegeCodes,
    PrivilegeCodesIter,
};
pub use parse_regional_document::{
    AamvaDocument, DisclosedAamvaAttribute, DisclosedEuAttribute, EuMdlDocument,
};
pub use validate_request_policy::{MdlRetentionPolicy, validate_mdl_disclosure_request};

#[cfg(any(feature = "native", feature = "wasm"))]
mod assess_batch_acceptance;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_batch_acceptance;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_batch_error;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_batch_work;
#[cfg(any(feature = "native", feature = "wasm"))]
mod evaluate_batch_elements;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use assess_batch_acceptance::assess_mdl_batch;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_batch_acceptance::{AcceptedMdlBatch, MdlBatchAssessment};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_batch_error::BatchAcceptanceErrorReason;
pub use rmdoc_proto::v1::{
    BatchAcceptanceDisposition, BatchAcceptanceOutcome, BatchAcceptancePolicy, BatchAgeRequirement,
    BatchAssociationAcceptance, BatchDocumentAcceptance, BatchDocumentDisposition,
    BatchResponseSize, BatchSizePolicy,
};

#[cfg(any(feature = "native", feature = "wasm"))]
mod bind_issuer_certificate;
#[cfg(any(feature = "native", feature = "wasm"))]
mod bind_profile_age;
#[cfg(any(feature = "native", feature = "wasm"))]
mod bind_session_age;
#[cfg(any(feature = "native", feature = "wasm"))]
mod create_driving_context;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_driving_rules;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_profile_error;
#[cfg(any(feature = "native", feature = "wasm"))]
mod evaluate_driving_policy;
#[cfg(any(feature = "native", feature = "wasm"))]
mod evaluate_profile_clock;
#[cfg(any(feature = "native", feature = "wasm"))]
mod evaluate_profile_rules;
#[cfg(any(feature = "native", feature = "wasm"))]
mod evaluate_profile_trust;
#[cfg(any(feature = "native", feature = "wasm"))]
mod match_issuer_subject;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_profile;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use bind_issuer_certificate::{MdlIssuerCertificateBinding, bind_mdl_issuer_certificate};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use bind_profile_age::{IssuerAuthenticatedMdlAgeBinding, bind_mdl_profile_age};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use bind_session_age::{SessionAuthenticatedMdlAgeBinding, bind_session_mdl_age};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_driving_rules::{
    CategoryDatePolicy, ConstraintAssessment, DrivingCriterion, MdlDrivingConstraintPolicy,
    NoDrivingConstraintRules,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_profile_error::{
    ProfileError, ProfileErrorReason, ProfileField, ProfileTrustErrorReason,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use evaluate_profile_clock::{MdlCalendarDate, MdlPolicyClock, UtcMdlPolicyClock};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use evaluate_profile_trust::{
    ApprovedMdlIssuer, EuropeanAcceptanceBasis, EuropeanAttestationKind, EvidenceWindow,
    FederalAcceptanceBasis, IssuerAuthorization, MdlIssuerProfile, MdlIssuerSubject,
    MdlIssuerTrustProvider,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use match_issuer_subject::IssuerSubjectClaimStatus;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_profile::{
    AuthenticatedMdlClaims, MdlProfilePolicy, MdlProfileReceipt, ProfileKind, ProfilePurpose,
    verify_mdl_profile,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use create_driving_context::DrivingEvaluationContext;

mod define_constants;
pub use define_constants::{
    AAMVA_NAMESPACE, EU_MDL_NAMESPACE, ISO_MDL_NAMESPACE, MAX_MDL_VALUE_BYTES, MDL_DOCUMENT_TYPE,
};

mod define_age_binding;
mod define_age_binding_error;
mod evaluate_age_binding;
mod match_mdl_age;
pub use define_age_binding::{MdlAgeBinding, MdlAgeTargetRoute, UnverifiedMdlAgeMatch};
pub use define_age_binding_error::AgeBindingErrorReason;
pub use match_mdl_age::match_mdl_age_disclosures;

#[cfg(any(feature = "native", feature = "wasm"))]
mod define_credential_status;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_credential_status::{
    CredentialFreshnessPolicy, CredentialState, CredentialStatusEvidence,
    MdlCredentialStatusProvider, StatusAssurance,
};

#[cfg(any(feature = "native", feature = "wasm"))]
mod define_deployment;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_deployment_error;
#[cfg(any(feature = "native", feature = "wasm"))]
mod evaluate_deployment_rules;
#[cfg(any(feature = "native", feature = "wasm"))]
mod evaluate_deployment_scope;
#[cfg(any(feature = "native", feature = "wasm"))]
mod resolve_deployment_issuer;
#[cfg(any(feature = "native", feature = "wasm"))]
mod resolve_status_signer;
#[cfg(any(feature = "native", feature = "wasm"))]
mod validate_deployment;
#[cfg(any(feature = "native", feature = "wasm"))]
mod validate_status_certificate;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_deployment_status;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_deployment::{
    DeploymentStatusCwt, DeploymentStatusTransport, SsiMdlDeployment, TrustedDeploymentSnapshot,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_deployment_error::{DeploymentError, DeploymentErrorReason};

#[cfg(any(feature = "native", feature = "wasm"))]
mod configure_deployment_status;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use configure_deployment_status::SsiDeploymentCertificateStatus;

#[cfg(any(feature = "native", feature = "wasm"))]
mod resolve_runtime_evidence;
