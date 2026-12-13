// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::manage_verification::{VerificationKind, with_job_kind};
use crate::{NativeCallbackFactoryV1, NativeReaderError};
use mdoc_crypto::{EntropySource, ReallyMeCrypto};
use mdoc_proximity::{ReaderTransportPlan, SessionControl};
use mdoc_reader::{
    FreshReaderOperation, ProvisionedProximityVerification, ProximityDocumentVerification,
};
use mdoc_trust::IssuerTrustError;
use rmdoc_proto_codec::{ProtectedProtobuf, RequestError};
use ssi_trust::TrustConfig;

/// Actual acquisition, native channel owner and trusted controls for one
/// synchronous verification from Swift, Kotlin, or C.
pub struct NativeVerificationSession<'a> {
    /// Selected plan tied to the acquired QR or NFC engagement.
    pub selection: &'a ReaderTransportPlan<'a>,
    /// Owned native callback context, destroyed if the invocation is unused.
    pub factory: NativeCallbackFactoryV1,
    /// Trusted entropy for the fresh reader key.
    pub entropy: &'a mut dyn EntropySource,
    /// Trusted worker cancellation and deadline.
    pub control: &'a mut dyn SessionControl,
}

impl NativeVerificationSession<'_> {
    /// Supply a one-shot ticket to a synchronous foreign invocation on this worker.
    /// The native caller can exchange one binary request and owns the returned
    /// response handle. When this scope returns, an unused ticket expires and
    /// the native context is destroyed. Keep the worker off UI/binder threads.
    /// # Errors
    /// Returns a fixed registration error if the worker already has an active
    /// invocation or a fresh ticket cannot be allocated.
    pub fn with_invocation<R>(
        self,
        policy: ProximityDocumentVerification<'_>,
        configure_trust: impl FnOnce(u64) -> Result<TrustConfig, IssuerTrustError>,
        invoke: impl FnOnce(i64) -> R,
    ) -> Result<R, NativeReaderError> {
        self.with_operation(
            VerificationKind::Document,
            |operation, request| operation.verify_protobuf(request, policy, configure_trust),
            invoke,
        )
    }

    /// Provision the same one-shot native call with a deployment trust source
    /// and a clock sampled after receipt of a complete candidate document.
    /// # Errors
    /// Returns a fixed registration error. Exchange, clock, and issuer
    /// failures are encoded in the generated native verification outcome.
    pub fn with_provisioned_invocation<R>(
        self,
        policy: ProvisionedProximityVerification<'_>,
        clock: impl FnOnce() -> Result<u64, IssuerTrustError>,
        invoke: impl FnOnce(i64) -> R,
    ) -> Result<R, NativeReaderError> {
        self.with_operation(
            VerificationKind::Document,
            |operation, request| operation.verify_provisioned_protobuf(request, policy, clock),
            invoke,
        )
    }

    pub(crate) fn with_operation<R>(
        self,
        kind: VerificationKind,
        run: impl FnOnce(
            FreshReaderOperation<'_, NativeCallbackFactoryV1, ReallyMeCrypto>,
            &[u8],
        ) -> Result<ProtectedProtobuf, RequestError>,
        invoke: impl FnOnce(i64) -> R,
    ) -> Result<R, NativeReaderError> {
        let Self {
            selection,
            mut factory,
            entropy,
            control,
        } = self;
        with_job_kind(
            kind,
            move |request| {
                run(
                    FreshReaderOperation {
                        selection,
                        factory: &mut factory,
                        crypto: &ReallyMeCrypto,
                        entropy,
                        control,
                    },
                    request,
                )
            },
            invoke,
        )
    }
}
