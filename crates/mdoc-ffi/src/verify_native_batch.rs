// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::manage_verification::VerificationKind;
use crate::{
    AcquiredNativeVerification, NativeAcquisitionErrorReason, NativeReaderError,
    NativeVerificationSession,
};
use mdoc_mdl::{MdlCredentialStatusProvider, MdlDrivingConstraintPolicy, MdlIssuerTrustProvider};
use mdoc_reader::BatchVerificationProviders;
use mdoc_trust::IssuerTrustError;

impl NativeVerificationSession<'_> {
    /// Supply an operation-specific one-shot aggregate invocation. Keys, issuer
    /// trust, regional policies and status remain actual Rust capabilities.
    /// The trusted clock is sampled after candidate receipt and teardown; the
    /// native command and result are generated binary Protobuf only.
    /// # Errors
    /// Return a fixed worker registration error. Authentication/policy failures
    /// are returned in the generated response without any partial disclosed values.
    pub fn with_batch_invocation<T, S, C, R>(
        self,
        providers: BatchVerificationProviders<'_, T, S, C>,
        clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
        invoke: impl FnOnce(i64) -> R,
    ) -> Result<R, NativeReaderError>
    where
        T: MdlIssuerTrustProvider,
        S: MdlCredentialStatusProvider,
        C: MdlDrivingConstraintPolicy,
    {
        self.with_operation(
            VerificationKind::Batch,
            |operation, request| operation.verify_batch_protobuf(request, providers, clock),
            invoke,
        )
    }
}
impl AcquiredNativeVerification<'_> {
    /// Bind the aggregate invocation to the original QR/NFC acquisition and its
    /// native callback owner. The worker ticket expires when invoke returns.
    /// # Errors
    /// Return fixed interruption, capture-plan or scoped registration failures.
    pub fn with_batch_invocation<T, S, C, R>(
        self,
        providers: BatchVerificationProviders<'_, T, S, C>,
        clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
        invoke: impl FnOnce(i64) -> R,
    ) -> Result<R, NativeAcquisitionErrorReason>
    where
        T: MdlIssuerTrustProvider,
        S: MdlCredentialStatusProvider,
        C: MdlDrivingConstraintPolicy,
    {
        let Self {
            acquisition,
            profile,
            factory,
            entropy,
            control,
        } = self;
        control
            .check()
            .map_err(NativeAcquisitionErrorReason::Interrupted)?;
        acquisition.with_transport_plan(profile, |selection| {
            control
                .check()
                .map_err(NativeAcquisitionErrorReason::Interrupted)?;
            NativeVerificationSession {
                selection,
                factory,
                entropy,
                control,
            }
            .with_batch_invocation(providers, clock, invoke)
            .map_err(Into::into)
        })?
    }
}
