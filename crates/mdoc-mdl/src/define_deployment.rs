// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DeploymentError, DeploymentErrorReason as Reason};
use buffa::DecodeOptions;
use mdoc_core::SensitiveBytes;
use rmdoc_proto::v1::{DeploymentStatusEndpoint, DeploymentTrustSnapshot};
use ssi_revocation::StatusChecker;
use ssi_trust::{SignatureVerifier, TrustSourceEvidence};
use std::cell::{Cell, RefCell};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(crate) const DIGEST_BYTES: usize = 32;
pub(crate) const MAX_DEPLOYMENT_BYTES: usize = 4_194_304;
pub(crate) const MAX_DEPLOYMENT_DEPTH: u32 = 8;
pub(crate) const MAX_JURISDICTION_BYTES: usize = 256;
pub(crate) const MAX_STATUS_URI_BYTES: usize = 2048;
pub(crate) const MAX_STATUS_EKU_COUNT: usize = 8;
pub(crate) const MAX_STATUS_OID_BYTES: usize = 64;
pub(crate) const MAX_QUALIFICATIONS: usize = 64;
pub(crate) const MAX_DEPLOYMENT_RECORDS: usize = 1024;

/// Guarded generated policy installed by an authorized host, never by a wallet.
/// The host authenticates its configuration channel and establishes regulatory
/// authority before supplying the expected SSI source/snapshot identity. Decoding
/// and this constructor cannot prove that an arbitrary public source is authoritative.
pub struct TrustedDeploymentSnapshot {
    pub(crate) message: DeploymentTrustSnapshot,
    pub(crate) source: TrustSourceEvidence,
}
impl ZeroizeOnDrop for TrustedDeploymentSnapshot {}
impl Drop for TrustedDeploymentSnapshot {
    fn drop(&mut self) {
        self.source.source_id.zeroize();
        self.source.snapshot_id.zeroize();
    }
}
impl TrustedDeploymentSnapshot {
    /// Adopt bounded generated configuration from the host's trusted provisioner.
    /// # Errors
    /// Reject unsupported, oversized, ambiguous or source-mismatched configuration.
    pub fn from_trusted_source(
        message: DeploymentTrustSnapshot,
        expected: TrustSourceEvidence,
    ) -> Result<Self, DeploymentError> {
        crate::validate_deployment::validate(&message, expected)?;
        Ok(Self {
            message,
            source: expected,
        })
    }

    /// Decode protected binary Protobuf from the same trusted provisioning channel.
    /// No JSON or independently maintained deployment DTO is accepted.
    /// # Errors
    /// Reject unknown fields, amplification, excessive depth or invalid configuration.
    pub fn decode_from_trusted_source(
        bytes: &[u8],
        expected: TrustSourceEvidence,
    ) -> Result<Self, DeploymentError> {
        let message = DecodeOptions::new()
            .with_max_message_size(MAX_DEPLOYMENT_BYTES)
            .with_element_memory_limit(MAX_DEPLOYMENT_BYTES)
            .with_recursion_limit(MAX_DEPLOYMENT_DEPTH)
            .reject_unknown_fields()
            .decode_from_slice::<DeploymentTrustSnapshot>(bytes)
            .map_err(|_| Reason::Configuration)?;
        Self::from_trusted_source(message, expected)
    }

    pub(crate) fn current(&self, now: u64) -> Result<(), DeploymentError> {
        crate::validate_deployment::current(
            self.message.not_before,
            self.message.observed_at,
            self.message.valid_until,
            now,
        )
    }
}

/// Protected untrusted CWT returned by a configured status transport.
pub type DeploymentStatusCwt = SensitiveBytes<{ ssi_status::MAX_TOKEN_STATUS_CWT_BYTES }>;

/// Injected host retrieval. The endpoint is selected from trusted configuration,
/// not synthesized from a credential URI. Hosts enforce HTTPS, redirects, endpoint
/// allowlists, deadlines and cancellation on their platform networking stack.
pub trait DeploymentStatusTransport {
    /// Obtain fresh administrative and jurisdictional observations from the
    /// host's existing SSI/Identity services for this actual authenticated input.
    /// The host authenticates the control-plane response before constructing its
    /// trusted snapshot. This port cannot change the operation's configured roots
    /// or issuer qualification. None selects provisioned cached evidence only.
    /// # Errors
    /// Return fixed source/authentication failures, never unverified network data.
    fn observe_administration(
        &self,
        _claims: &crate::AuthenticatedMdlClaims<'_>,
        _now: u64,
    ) -> Result<Option<TrustedDeploymentSnapshot>, DeploymentError> {
        Ok(None)
    }

    /// Obtain authoritative rule observations for the actual selected context.
    /// # Errors
    /// Return a fixed authenticated-source failure or no observation.
    fn observe_jurisdiction(
        &self,
        _context: &crate::DrivingEvaluationContext<'_>,
    ) -> Result<Option<TrustedDeploymentSnapshot>, DeploymentError> {
        Ok(None)
    }

    /// Retrieve untrusted bytes; only SSI's authenticated result can establish status.
    /// # Errors
    /// Return fixed availability/resource failures without URLs or response bodies.
    fn retrieve(
        &self,
        endpoint: &DeploymentStatusEndpoint,
        now: u64,
    ) -> Result<DeploymentStatusCwt, DeploymentError>;
}

/// Concrete SSI-backed issuer, credential-status and jurisdiction-rule capabilities.
/// Reuse the same instance in aggregate verification's three provider slots and
/// issuer path-policy slot. Each operation binds the host's fresh transaction ID.
pub struct SsiMdlDeployment<'a, T> {
    pub(crate) snapshot: &'a TrustedDeploymentSnapshot,
    pub(crate) transaction: SensitiveBytes<DIGEST_BYTES>,
    pub(crate) transport: &'a T,
    pub(crate) signatures: &'a dyn SignatureVerifier,
    pub(crate) jurisdiction_runtime:
        RefCell<Option<crate::resolve_runtime_evidence::RuntimeObservation>>,
    pub(crate) runtime: RefCell<Option<crate::resolve_runtime_evidence::RuntimeObservation>>,
    pub(crate) evaluating: Cell<bool>,
    pub(crate) certificate_status: &'a dyn StatusChecker,
}
// The transaction digest and runtime observations have zeroizing owners; the
// snapshot, transport and services are borrowed, so T owns nothing here.
impl<T> ZeroizeOnDrop for SsiMdlDeployment<'_, T> {}
impl<'a, T: DeploymentStatusTransport> SsiMdlDeployment<'a, T> {
    /// Bind immutable provisioning and existing SSI signature/status services.
    /// Certificate status may be SSI's composed OCSP/CRL checker; it never supplies
    /// issuer qualification or an administrative licence-status conclusion.
    /// # Errors
    /// Reject an unset transaction identity or protected-buffer allocation failure.
    pub fn new(
        snapshot: &'a TrustedDeploymentSnapshot,
        transaction_id: &[u8; DIGEST_BYTES],
        transport: &'a T,
        signatures: &'a dyn SignatureVerifier,
        certificate_status: &'a dyn StatusChecker,
    ) -> Result<Self, DeploymentError> {
        if transaction_id.iter().all(|value| *value == 0) {
            return Err(Reason::Context.into());
        }
        Ok(Self {
            snapshot,
            transaction: SensitiveBytes::copy_from_slice(transaction_id)
                .map_err(|_| Reason::Resource)?,
            transport,
            signatures,
            certificate_status,
            runtime: RefCell::new(None),
            evaluating: Cell::new(false),
            jurisdiction_runtime: RefCell::new(None),
        })
    }
}
impl core::fmt::Debug for TrustedDeploymentSnapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TrustedDeploymentSnapshot(REDACTED)")
    }
}
impl<T> core::fmt::Debug for SsiMdlDeployment<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SsiMdlDeployment(REDACTED)")
    }
}
