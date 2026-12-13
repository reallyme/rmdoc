// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    BleError, BleGattReaderPlan, NativeBleCapabilities, NativeBleCarrier, NativeNfcCapabilities,
    NfcCarrierConfiguration, NfcReaderPlan, ReaderBleRole, ReaderTransportPlan, TransportPlanError,
};
use mdoc_core::{
    DeviceRetrievalMethod, HandoverCapture, IsoEncodingProfile,
    MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES, MAX_HANDOVER_ENCODED_BYTES, ProximityEngagementContext,
    ProximityHandoverMethod, QrDeviceEngagement, ReaderError, RetrievalOptions,
    UnverifiedDeviceEngagement, match_proximity_engagement,
};
use thiserror::Error;

/// Select one entry from the actual QR retrieval-method collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QrMethodSelection {
    /// Use the zero-based position in the original QR advertisement.
    Index(usize),
    /// Use the first entry in capture order supporting the selected native transport.
    FirstCompatible,
}

/// Transport and capabilities chosen by the platform for a QR acquisition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QrTransport {
    /// BLE in the caller's explicitly selected reader role.
    Ble {
        /// Platform reader role.
        role: ReaderBleRole,
        /// Actual supported native roles.
        native: NativeBleCapabilities,
    },
    /// NFC with actual command and response data-field capabilities.
    Nfc(NativeNfcCapabilities),
}

/// Native-decoded carrier chosen from the same NFC exchange as the handover.
pub enum NfcHandoverTransport<'a> {
    /// Selected BLE OOB carrier.
    Ble {
        /// Validated roles, UUID and Select or Request provenance supplied by the native parser.
        carrier: &'a NativeBleCarrier<'a>,
        /// Platform reader role.
        role: ReaderBleRole,
        /// Actual supported native roles.
        native: NativeBleCapabilities,
    },
    /// Selected native-decoded NFC carrier from Handover Select.
    Nfc {
        /// Carrier checked against its actual Alternative Carrier reference.
        carrier: &'a NfcCarrierConfiguration<'a>,
        /// Actual native ISO-DEP data-field capabilities.
        native: NativeNfcCapabilities,
    },
}

/// Input from a platform QR scan or NFC handover.
/// The host owns the raw input bytes and, for NFC, supplies projections from
/// the same native NDEF acquisition. The library binds the exact original
/// handover to its scoped transport plan.
pub enum ReaderAcquisition<'a> {
    /// Exact bytes received from the native QR scanner.
    Qr {
        /// Original URI bytes before decoding.
        uri: &'a [u8],
        /// How to select one advertised retrieval method.
        method: QrMethodSelection,
        /// Native transport preference and capabilities.
        transport: QrTransport,
    },
    /// Exact NFC capture and associated native-decoded records.
    Nfc {
        /// DeviceEngagement record payload from the actual Handover Select.
        engagement: &'a [u8],
        /// Original Handover Select and, when negotiated, Handover Request.
        capture: HandoverCapture<'a>,
        /// Selected actual native-decoded carrier.
        transport: NfcHandoverTransport<'a>,
    },
}

/// Stable acquisition-to-transport errors without captured buffers or addresses.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum AcquisitionPlanErrorReason {
    /// Engagement or handover did not satisfy the existing wire model.
    #[error("reader acquisition wire failed: {0}")]
    Wire(#[from] ReaderError),
    /// An NFC operation received a QR capture.
    #[error("reader acquisition method mismatch")]
    CaptureKind,
    /// The QR selection matched no advertised entry.
    #[error("reader acquisition has no matching QR retrieval method")]
    NoQrMethod,
    /// Selected BLE roles or UUIDs failed the scoped plan rules.
    #[error("reader acquisition BLE selection failed: {0}")]
    Ble(#[from] BleError),
    /// Selected NFC options failed the scoped plan rules.
    #[error("reader acquisition NFC selection failed: {0}")]
    Nfc(#[from] TransportPlanError),
}

impl ReaderAcquisition<'_> {
    /// Bind the selected native transport and actual capture until `run` returns.
    /// The scope retains exact QR CBOR or NFC handover bytes. Native NFC record
    /// decoding and same-capture association remain the platform's responsibility.
    ///
    /// The plan borrows the scoped decoder and handover storage.
    /// ```compile_fail
    /// use mdoc_core::IsoEncodingProfile;
    /// use mdoc_proximity::{AcquisitionPlanErrorReason, ReaderAcquisition, ReaderTransportPlan};
    /// fn escape(
    ///     acquisition: ReaderAcquisition<'_>,
    /// ) -> Result<&'static ReaderTransportPlan<'static>, AcquisitionPlanErrorReason> {
    ///     acquisition.with_transport_plan(IsoEncodingProfile::Iso2021, |plan| plan)
    /// }
    /// ```
    ///
    /// # Errors
    /// Returns fixed acquisition, wire, or transport selection reasons before I/O.
    pub fn with_transport_plan<R>(
        self,
        profile: IsoEncodingProfile,
        run: impl FnOnce(&ReaderTransportPlan<'_>) -> R,
    ) -> Result<R, AcquisitionPlanErrorReason> {
        match self {
            Self::Qr {
                uri,
                method,
                transport,
            } => {
                let decoded = QrDeviceEngagement::decode(uri, profile)?;
                let engagement = decoded.engagement()?;
                let capture = HandoverCapture::qr();
                let handover = capture.encode::<MAX_HANDOVER_ENCODED_BYTES>()?;
                let handover = handover.view(profile)?;
                let context = match_proximity_engagement(&engagement, &capture, &handover)?;
                let method = qr_method(&context, method, transport)?;
                match transport {
                    QrTransport::Ble { role, native } => {
                        let plan = BleGattReaderPlan::from_qr(&context, &method, role, native)?;
                        Ok(run(&ReaderTransportPlan::BleGatt(&plan)))
                    }
                    QrTransport::Nfc(native) => {
                        let plan = NfcReaderPlan::from_qr(&context, &method, native)?;
                        Ok(run(&ReaderTransportPlan::Nfc(&plan)))
                    }
                }
            }
            Self::Nfc {
                engagement,
                capture,
                transport,
            } => {
                if capture.method() == ProximityHandoverMethod::Qr {
                    return Err(AcquisitionPlanErrorReason::CaptureKind);
                }
                let engagement = UnverifiedDeviceEngagement::parse::<
                    MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES,
                >(engagement, profile)?;
                let handover = capture.encode::<MAX_HANDOVER_ENCODED_BYTES>()?;
                let handover = handover.view(profile)?;
                let context = match_proximity_engagement(&engagement, &capture, &handover)?;
                match transport {
                    NfcHandoverTransport::Ble {
                        carrier,
                        role,
                        native,
                    } => {
                        let plan = BleGattReaderPlan::from_native_handover(
                            &context, carrier, role, native,
                        )?;
                        Ok(run(&ReaderTransportPlan::BleGatt(&plan)))
                    }
                    NfcHandoverTransport::Nfc { carrier, native } => {
                        let plan = NfcReaderPlan::from_native_handover(&context, carrier, native)?;
                        Ok(run(&ReaderTransportPlan::Nfc(&plan)))
                    }
                }
            }
        }
    }
}

fn qr_method<'a>(
    context: &'a ProximityEngagementContext<'a>,
    selection: QrMethodSelection,
    transport: QrTransport,
) -> Result<DeviceRetrievalMethod<'a>, AcquisitionPlanErrorReason> {
    let collection = context
        .engagement()
        .retrieval_methods()
        .ok_or(AcquisitionPlanErrorReason::NoQrMethod)?;
    let mut methods = collection.methods()?;
    if let QrMethodSelection::Index(index) = selection {
        return methods
            .nth(index)
            .transpose()?
            .ok_or(AcquisitionPlanErrorReason::NoQrMethod);
    }
    if let QrTransport::Ble { role, native } = transport {
        native.require(role)?;
    }
    for method in methods {
        let method = method?;
        let compatible = match (transport, method.options()) {
            (QrTransport::Ble { role, .. }, RetrievalOptions::Ble(options)) => match role {
                ReaderBleRole::CentralClient => options.peripheral_server_uuid().is_some(),
                ReaderBleRole::PeripheralServer => options.central_client_uuid().is_some(),
            },
            (QrTransport::Nfc(_), RetrievalOptions::Nfc(_)) => true,
            _ => false,
        };
        if compatible {
            return Ok(method);
        }
    }
    Err(AcquisitionPlanErrorReason::NoQrMethod)
}
