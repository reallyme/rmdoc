// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    BleGattReaderPlan, NfcReaderPlan, ProximityTransport, ProximityTransportError, SessionControl,
    TransportPlanError, TransportPlanErrorReason,
};
use mdoc_core::{EncodedProximityTranscript, ProximityEngagementContext};
use zeroize::ZeroizeOnDrop;

/// Selected validated parameters borrowed from an actual acquisition-bound plan.
/// This supplies configuration and object association, never peer identity or trust.
pub enum ReaderTransportPlan<'a> {
    /// Native GATT transport in the selected reader role.
    BleGatt(&'a BleGattReaderPlan<'a>),
    /// Native ISO-DEP transport using the checked peer/native data-field limits.
    Nfc(&'a NfcReaderPlan<'a>),
}
impl<'a> ReaderTransportPlan<'a> {
    /// Borrow the actual acquisition object underlying the chosen transport.
    #[must_use]
    pub const fn context(&self) -> &'a ProximityEngagementContext<'a> {
        match self {
            Self::BleGatt(plan) => plan.context(),
            Self::Nfc(plan) => plan.context(),
        }
    }
    /// Require the same acquisition object as this locally encoded transcript.
    /// Equal encoded bytes from another context cannot replace this relationship.
    /// # Errors
    /// Returns TranscriptMismatch before any native factory or activation is invoked.
    pub fn bind_transcript(
        &self,
        transcript: &EncodedProximityTranscript<'_>,
    ) -> Result<(), TransportPlanError> {
        if !core::ptr::eq(self.context(), transcript.context()) {
            return Err(TransportPlanErrorReason::TranscriptMismatch.into());
        }
        Ok(())
    }
}
impl core::fmt::Debug for ReaderTransportPlan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReaderTransportPlan(REDACTED)")
    }
}

/// Native host configuration boundary; hardware/protocol stacks remain native.
/// Preparation may allocate an owned handle but must not activate a channel or
/// deliver data. It must not retain borrowed plans/buffers or credential evidence.
/// Necessary UUID/configuration copies need protected native owners and destruction.
/// The returned unactivated transport owns all handles and releases them on drop.
pub trait NativeTransportFactory: ZeroizeOnDrop {
    /// Linear owned channel produced by this factory.
    type Transport: ProximityTransport;
    /// Configure exactly the supplied selected parameters under trusted control.
    /// Native capabilities represented by the plan must reflect actual platform support.
    /// # Errors
    /// Returns fixed native configuration/control failures, never platform diagnostics.
    fn prepare(
        &mut self,
        plan: &ReaderTransportPlan<'_>,
        control: &mut dyn SessionControl,
    ) -> Result<Self::Transport, ProximityTransportError>;
}
