// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::match_selection::is_actual_qr_method;
use crate::{
    NativeNfcCapabilities, NfcCarrierConfiguration, NfcExchangePlan, TransportPlanError,
    TransportPlanErrorReason,
};
use mdoc_core::{
    DeviceRetrievalMethod, ProximityEngagementContext, ProximityHandoverMethod, RetrievalOptions,
};

enum Source<'a> {
    Qr(&'a DeviceRetrievalMethod<'a>),
    Nfc(&'a NfcCarrierConfiguration<'a>),
}

/// Effective NFC configuration retaining the actual acquisition and peer source.
/// Native NDEF parsing/carrier association and physical-capability provenance remain
/// trusted adapter responsibilities. No APDU or radio I/O occurs during planning.
/// The plan cannot escape its actual selected method object:
/// ```compile_fail
/// use mdoc_core::{DeviceRetrievalMethod, ProximityEngagementContext};
/// use mdoc_proximity::{NativeNfcCapabilities, NfcReaderPlan, TransportPlanError};
/// fn invalid_owner<'a>(
///     context: &'a ProximityEngagementContext<'a>,
///     method: DeviceRetrievalMethod<'a>,
///     native: NativeNfcCapabilities,
/// ) -> Result<NfcReaderPlan<'a>, TransportPlanError> {
///     NfcReaderPlan::from_qr(context, &method, native)
/// }
/// ```
pub struct NfcReaderPlan<'a> {
    context: &'a ProximityEngagementContext<'a>,
    source: Source<'a>,
    exchange: NfcExchangePlan,
}
impl<'a> NfcReaderPlan<'a> {
    /// Select NFC from this actual QR engagement collection, then intersect capacities.
    /// # Errors
    /// Returns fixed acquisition/method or capacity-intersection reasons.
    pub fn from_qr(
        context: &'a ProximityEngagementContext<'a>,
        method: &'a DeviceRetrievalMethod<'a>,
        native: NativeNfcCapabilities,
    ) -> Result<Self, TransportPlanError> {
        if !is_actual_qr_method(context, method) {
            return Err(TransportPlanErrorReason::AcquisitionMismatch.into());
        }
        let RetrievalOptions::Nfc(options) = method.options() else {
            return Err(TransportPlanErrorReason::UnsupportedMethod.into());
        };
        // 2021 8.3.3.1.2 / DIS 11.2 cap data fields by both actual peer and
        // native limits. Complete APDU framing stays with the native adapter.
        Ok(Self {
            context,
            source: Source::Qr(method),
            exchange: NfcExchangePlan::from_qr(options, native)?,
        })
    }
    /// Select a native-parsed NFC carrier for this actual static/negotiated acquisition.
    /// The adapter must supply its carrier from the actual captured Handover Select.
    /// # Errors
    /// Returns acquisition mismatch for QR, or fixed capacity-intersection failures.
    pub fn from_native_handover(
        context: &'a ProximityEngagementContext<'a>,
        carrier: &'a NfcCarrierConfiguration<'a>,
        native: NativeNfcCapabilities,
    ) -> Result<Self, TransportPlanError> {
        if context.capture().method() == ProximityHandoverMethod::Qr {
            return Err(TransportPlanErrorReason::AcquisitionMismatch.into());
        }
        Ok(Self {
            context,
            source: Source::Nfc(carrier),
            exchange: NfcExchangePlan::from_carrier(carrier, native)?,
        })
    }
    /// Borrow the actual acquisition object used for this selection.
    #[must_use]
    pub const fn context(&self) -> &'a ProximityEngagementContext<'a> {
        self.context
    }
    /// Borrow the actual QR selection, if QR supplied the NFC options.
    #[must_use]
    pub const fn qr_method(&self) -> Option<&'a DeviceRetrievalMethod<'a>> {
        match self.source {
            Source::Qr(method) => Some(method),
            Source::Nfc(_) => None,
        }
    }
    /// Borrow the actual native carrier projection, if acquisition used NFC.
    #[must_use]
    pub const fn native_carrier(&self) -> Option<&'a NfcCarrierConfiguration<'a>> {
        match self.source {
            Source::Nfc(carrier) => Some(carrier),
            Source::Qr(_) => None,
        }
    }
    /// Effective data-field limits for the native ENVELOPE/response adapter.
    #[must_use]
    pub const fn exchange(&self) -> NfcExchangePlan {
        self.exchange
    }
}
impl core::fmt::Debug for NfcReaderPlan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NfcReaderPlan(REDACTED)")
    }
}
