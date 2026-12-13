// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Mdoc-specific composition over SSI certificate paths and certificate status.
//! No DER parser, path builder, signature primitive or revocation engine lives here.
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

mod configure_issuer_trust;
mod define_certificate_profile_error;
mod define_document_signer_fields_error;
mod define_error;
mod define_iaca_profile_error;
mod define_reader_credential_error;
mod define_reader_services_error;
mod define_reader_signature_suite;
mod evaluate_issuer_policy;
mod resolve_issuer_path;
mod verify_certificate_path;
mod verify_certificate_profiles;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_certificate_signatures;
mod verify_document_signer_fields;
mod verify_iaca_certificate;
mod verify_iaca_link_certificate;
mod verify_issuer_path;
mod verify_reader_certificate;
mod verify_reader_credential;
mod verify_reader_services;
mod verify_signing_certificate;

pub use configure_issuer_trust::{
    IssuerPathConfiguration, IssuerStatusSources, IssuerTrustProvision,
};
pub use define_certificate_profile_error::{
    CertificateProfileError, CertificateProfileErrorReason, CertificateSignatureErrorReason,
};
pub use define_document_signer_fields_error::{
    DocumentSignerFieldsError, DocumentSignerFieldsErrorReason,
};
pub use define_error::{IssuerTrustError, IssuerTrustErrorReason};
pub use define_iaca_profile_error::{IacaProfileError, IacaProfileErrorReason};
pub use define_reader_credential_error::{ReaderCredentialError, ReaderCredentialErrorReason};
pub use define_reader_services_error::{
    ReaderCaServiceErrorReason, ReaderServicesError, ReaderServicesErrorReason,
};
pub use define_reader_signature_suite::ReaderSignatureSuite;
pub use evaluate_issuer_policy::IssuerCertificateScope;
pub use resolve_issuer_path::{ResolvedIssuerPath, SsiIssuerTrustContext};
pub use verify_certificate_profiles::{
    MdlIssuerCertificateProfile, ReaderCertificateProfile, verify_mdl_issuer_certificate_profile,
    verify_reader_certificate_profile,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_certificate_signatures::SsiCertificateSignatures;
pub use verify_document_signer_fields::{
    MdlDocumentSignerFields, verify_mdl_document_signer_fields,
};
pub use verify_iaca_certificate::{MdlIacaCertificate, verify_mdl_iaca_certificate};
pub use verify_iaca_link_certificate::{
    IacaLinkCertificateProfile, verify_iaca_link_certificate_profile,
};
pub use verify_issuer_path::resolve_ssi_issuer_path;
pub use verify_reader_credential::{ResolvedReaderCredential, resolve_ssi_reader_credential};
pub use verify_reader_services::{
    MAX_READER_OCSP_URI_BYTES, ReaderCaServiceContext, ReaderCaServiceProvider,
    ReaderOcspAssessment, ReaderOcspProfile, ReaderOcspRequirement, verify_reader_ocsp_profile,
};

mod define_certificate_details_error;
mod verify_certificate_details;
mod verify_contact_crl;
mod verify_subject_encoding;
pub use define_certificate_details_error::{
    CertificateDetailsError, CertificateDetailsErrorReason,
};
pub use verify_certificate_details::{
    MdlDocumentSignerDetails, ReaderCertificateDetails, verify_mdl_document_signer_details,
    verify_reader_certificate_details,
};
pub use verify_reader_services::ReaderIssuingAuthorityKind;
