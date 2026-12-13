// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use ssi_trust::{SignatureVerifier, SignatureVerifyError};
use ssi_x509::{X509Chain, verify_chain_signatures_pure_rust};

/// Portable SSI certificate signature adapter with no default OpenSSL coupling.
/// SSI owns signature algorithms and unsupported path-constraint enforcement.
pub struct SsiCertificateSignatures;
impl SignatureVerifier for SsiCertificateSignatures {
    fn verify_chain(
        &self,
        chain: &X509Chain,
        _at: time::OffsetDateTime,
    ) -> Result<(), SignatureVerifyError> {
        verify_chain_signatures_pure_rust(chain).map_err(|error| {
            // SSI preserves the primitive's owner reason in component failures.
            // Its schema-owned conversion supplies the same protocol context for
            // wrapped and local errors; neither may turn an invalid signature
            // into an unavailable provider or depend on diagnostic text.
            use IdentityCoreErrorReason::{
                IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_CHAIN_ISSUER_MISMATCH,
                IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_INVALID_SIGNATURE,
                IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_UNSUPPORTED_ALGORITHM,
            };
            match IdentityCoreErrorReason::from(error) {
                IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_INVALID_SIGNATURE
                | IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_CHAIN_ISSUER_MISMATCH => {
                    SignatureVerifyError::InvalidSignature
                }
                IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_UNSUPPORTED_ALGORITHM => {
                    SignatureVerifyError::UnsupportedAlgorithm
                }
                _ => SignatureVerifyError::BackendFailure,
            }
        })
    }
}
