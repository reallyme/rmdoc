// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{NativeCallbackFactoryV1, NativeReaderError, NativeVerificationSession};
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::EntropySource;
use mdoc_proximity::{
    AcquisitionPlanErrorReason, ReaderAcquisition, SessionControl, SessionInterruption,
};
use mdoc_reader::ProvisionedProximityVerification;
use mdoc_trust::IssuerTrustError;
use thiserror::Error;

/// One native capture and its inputs for a verified SDK invocation.
pub struct AcquiredNativeVerification<'a> {
    /// Actual native scan or handover and selected transport capabilities.
    pub acquisition: ReaderAcquisition<'a>,
    /// Explicit wire profile for this acquisition.
    pub profile: IsoEncodingProfile,
    /// Owned native callback context for this capture.
    pub factory: NativeCallbackFactoryV1,
    /// Trusted entropy for the fresh reader key.
    pub entropy: &'a mut dyn EntropySource,
    /// Trusted worker cancellation and deadline.
    pub control: &'a mut dyn SessionControl,
}

impl AcquiredNativeVerification<'_> {
    /// Select the transport from the capture and supply a one-shot verification
    /// ticket on this worker. The capture and plan remain live until `invoke`
    /// returns. The ticket uses the same protected Protobuf result contract as
    /// `NativeVerificationSession::with_provisioned_invocation`.
    /// # Errors
    /// Returns fixed cancellation, acquisition or registration reasons before
    /// native channel preparation. The owned factory is released on failure.
    pub fn with_provisioned_invocation<R>(
        self,
        policy: ProvisionedProximityVerification<'_>,
        clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
        invoke: impl FnOnce(i64) -> R,
    ) -> Result<R, NativeAcquisitionErrorReason> {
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
            .with_provisioned_invocation(policy, clock, invoke)
            .map_err(Into::into)
        })?
    }
}

/// Fixed failures before an acquired native session can supply a ticket.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum NativeAcquisitionErrorReason {
    /// The capture or transport choice failed its scoped plan rules.
    #[error("native reader acquisition failed: {0}")]
    Acquisition(#[from] AcquisitionPlanErrorReason),
    /// Trusted cancellation or deadline stopped preparation.
    #[error("native reader acquisition interrupted: {0:?}")]
    Interrupted(SessionInterruption),
    /// The worker could not register an invocation.
    #[error("native reader invocation failed: {0}")]
    Invocation(#[from] NativeReaderError),
}
