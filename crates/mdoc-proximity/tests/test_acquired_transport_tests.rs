// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Scoped QR and NFC transport selection regressions.

use hex_literal::hex;
use mdoc_core::{
    EngagementErrorReason, ErrorReason, HandoverCapture, IsoEncodingProfile, ReaderError,
};
use mdoc_proximity::{
    AcquisitionPlanErrorReason, BleError, BleErrorReason, NativeBleCapabilities, NativeBleCarrier,
    NativeBleUuidSource, NativeNfcCapabilities, NfcCarrierConfiguration, NfcError,
    NfcHandoverTransport, QrMethodSelection, QrTransport, ReaderAcquisition, ReaderBleRole,
    ReaderTransportPlan,
};
use thiserror::Error;

// Synthetic DeviceEngagement with the P-256 generator and ordered NFC, BLE methods.
const URI: &[u8] = b"mdoc:owBjMS4wAYIB2BhYS6QBAiABIVggaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpYiWCBP40Li_hp_m47n60p8D54WK84zV2sxXs7LtkBoN79R9QKCgwEBogAY_wEZAQCDAgGkAPUB9QpQAAECAwQFBgeACQoLDA0ODwtQAAECAwQFBgeACQoLDA0ODw";
const QR_ENGAGEMENT: &[u8] = &hex!(
    "a30063312e30018201d818584ba4010220012158206b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
     2258204fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
     0282830101a20018ff01190100830201a400f501f50a50000102030405060780090a0b0c0d0e0f0b50000102030405060780090a0b0c0d0e0f"
);
const NFC_ENGAGEMENT: &[u8] = &hex!(
    "a20063312e30018201d818584ba4010220012158206b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
     2258204fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
);
const UUID: [u8; 16] = hex!("000102030405060780090a0b0c0d0e0f");
const BOTH: NativeBleCapabilities = NativeBleCapabilities::new(true, true);
const PROFILE: IsoEncodingProfile = IsoEncodingProfile::Iso2021;

#[derive(Debug, Error)]
enum TestError {
    #[error("unexpected transport plan")]
    Plan,
    #[error("acquisition failed")]
    Acquisition(#[from] AcquisitionPlanErrorReason),
    #[error("NFC fixture failed")]
    Nfc(#[from] NfcError),
    #[error("BLE fixture failed")]
    Ble(#[from] BleError),
    #[error("wire fixture failed")]
    Wire(#[from] ReaderError),
}

#[test]
fn qr_retains_exact_engagement_and_selects_nfc_in_capture_order() -> Result<(), TestError> {
    let native = NativeNfcCapabilities::new(127, 128, false)?;
    for method in [
        QrMethodSelection::Index(0),
        QrMethodSelection::FirstCompatible,
    ] {
        ReaderAcquisition::Qr {
            uri: URI,
            method,
            transport: QrTransport::Nfc(native),
        }
        .with_transport_plan(PROFILE, |selection| {
            let ReaderTransportPlan::Nfc(plan) = selection else {
                return Err(TestError::Plan);
            };
            assert_eq!(plan.context().engagement().as_encoded(), QR_ENGAGEMENT);
            assert_eq!(plan.context().handover().as_encoded(), &[0xf6]);
            assert_eq!(plan.qr_method().map(|entry| entry.position()), Some(0));
            assert_eq!(plan.exchange().command_data_bytes(), 127);
            assert_eq!(plan.exchange().response_data_bytes(), 128);
            assert!(!plan.exchange().extended_length_supported());
            Ok(())
        })??;
    }
    Ok(())
}

#[test]
fn qr_skips_other_transport_and_uses_the_selected_peer_role() -> Result<(), TestError> {
    for role in [
        ReaderBleRole::CentralClient,
        ReaderBleRole::PeripheralServer,
    ] {
        ReaderAcquisition::Qr {
            uri: URI,
            method: QrMethodSelection::FirstCompatible,
            transport: QrTransport::Ble { role, native: BOTH },
        }
        .with_transport_plan(PROFILE, |selection| {
            let ReaderTransportPlan::BleGatt(plan) = selection else {
                return Err(TestError::Plan);
            };
            assert_eq!(plan.qr_method().map(|entry| entry.position()), Some(1));
            assert_eq!(plan.service_uuid(), &UUID);
            assert_eq!(plan.role(), role);
            Ok(())
        })??;
    }
    Ok(())
}

#[test]
fn rejected_qr_selection_never_exposes_a_plan() {
    let role = ReaderBleRole::CentralClient;
    let ble = QrTransport::Ble { role, native: BOTH };
    let unavailable = QrTransport::Ble {
        role,
        native: NativeBleCapabilities::new(false, true),
    };
    for (method, transport, expected) in [
        (
            QrMethodSelection::Index(usize::MAX),
            ble,
            AcquisitionPlanErrorReason::NoQrMethod,
        ),
        (
            QrMethodSelection::Index(0),
            ble,
            AcquisitionPlanErrorReason::Ble(BleErrorReason::UnsupportedMethod.into()),
        ),
        (
            QrMethodSelection::FirstCompatible,
            unavailable,
            AcquisitionPlanErrorReason::Ble(BleErrorReason::NativeRole.into()),
        ),
    ] {
        let mut ran = false;
        let result = ReaderAcquisition::Qr {
            uri: URI,
            method,
            transport,
        }
        .with_transport_plan(PROFILE, |_| ran = true);
        assert_eq!(result, Err(expected));
        assert!(!ran);
    }
    let result = ReaderAcquisition::Qr {
        uri: b"mdoc:??",
        method: QrMethodSelection::FirstCompatible,
        transport: ble,
    }
    .with_transport_plan(PROFILE, |_| {});
    assert_eq!(
        result,
        Err(AcquisitionPlanErrorReason::Wire(
            ErrorReason::InvalidBase64Url.into()
        )),
    );
}

#[test]
fn nfc_binds_static_and_negotiated_handover_and_the_supplied_carrier() -> Result<(), TestError> {
    let carrier = NfcCarrierConfiguration::from_native_record(
        b"iso.org:18013:nfc",
        b"nfc",
        b"nfc",
        &[1, 2, 1, 255, 3, 2, 1, 0],
    )?;
    let native = NativeNfcCapabilities::new(100, 200, false)?;
    let select = b"select";
    let request = b"request";
    for (capture, expected_request, encoded) in [
        (
            HandoverCapture::nfc_static(select)?,
            None,
            b"\x82\x46select\xf6".as_slice(),
        ),
        (
            HandoverCapture::nfc_negotiated(select, request)?,
            Some(request.as_slice()),
            b"\x82\x46select\x47request".as_slice(),
        ),
    ] {
        ReaderAcquisition::Nfc {
            engagement: NFC_ENGAGEMENT,
            capture,
            transport: NfcHandoverTransport::Nfc {
                carrier: &carrier,
                native,
            },
        }
        .with_transport_plan(PROFILE, |selection| {
            let ReaderTransportPlan::Nfc(plan) = selection else {
                return Err(TestError::Plan);
            };
            assert_eq!(plan.context().engagement().as_encoded(), NFC_ENGAGEMENT);
            let handover = plan.context().handover();
            assert_eq!(handover.select_message(), Some(select.as_slice()));
            assert_eq!(handover.request_message(), expected_request);
            assert_eq!(handover.as_encoded(), encoded);
            assert!(plan.qr_method().is_none());
            assert!(
                plan.native_carrier()
                    .is_some_and(|actual| core::ptr::eq(actual, &carrier))
            );
            assert_eq!(plan.exchange().command_data_bytes(), 100);
            assert_eq!(plan.exchange().response_data_bytes(), 200);
            Ok(())
        })??;
    }
    Ok(())
}

#[test]
fn nfc_rejects_conflicting_acquisition_and_negotiated_uuid_source() -> Result<(), TestError> {
    let select = b"select";
    let request = b"request";
    let carrier = NativeBleCarrier::new(true, true, &UUID, NativeBleUuidSource::Select)?;
    for (engagement, capture, expected) in [
        (
            NFC_ENGAGEMENT,
            HandoverCapture::qr(),
            AcquisitionPlanErrorReason::CaptureKind,
        ),
        (
            QR_ENGAGEMENT,
            HandoverCapture::nfc_static(select)?,
            AcquisitionPlanErrorReason::Wire(EngagementErrorReason::NfcMethodsForbidden.into()),
        ),
        (
            NFC_ENGAGEMENT,
            HandoverCapture::nfc_negotiated(select, request)?,
            AcquisitionPlanErrorReason::Ble(BleErrorReason::UuidSource.into()),
        ),
    ] {
        let mut ran = false;
        let result = ReaderAcquisition::Nfc {
            engagement,
            capture,
            transport: NfcHandoverTransport::Ble {
                carrier: &carrier,
                role: ReaderBleRole::PeripheralServer,
                native: BOTH,
            },
        }
        .with_transport_plan(PROFILE, |_| ran = true);
        assert_eq!(result, Err(expected));
        assert!(!ran);
    }

    let carrier = NativeBleCarrier::new(true, true, &UUID, NativeBleUuidSource::Request)?;
    ReaderAcquisition::Nfc {
        engagement: NFC_ENGAGEMENT,
        capture: HandoverCapture::nfc_negotiated(select, request)?,
        transport: NfcHandoverTransport::Ble {
            carrier: &carrier,
            role: ReaderBleRole::PeripheralServer,
            native: BOTH,
        },
    }
    .with_transport_plan(PROFILE, |selection| {
        let ReaderTransportPlan::BleGatt(plan) = selection else {
            return Err(TestError::Plan);
        };
        assert_eq!(plan.service_uuid(), &UUID);
        assert_eq!(
            plan.context().handover().request_message(),
            Some(request.as_slice())
        );
        Ok(())
    })??;
    Ok(())
}

#[test]
fn native_nfc_preserves_each_service_identifier_variant() -> Result<(), TestError> {
    let select = b"select";
    let request = b"request";
    for profile in [PROFILE, IsoEncodingProfile::Edition2Draft] {
        for variant in [0x00, 0x80, 0xc0, 0xe0] {
            for (capture, role, source) in [
                (
                    HandoverCapture::nfc_static(select)?,
                    ReaderBleRole::CentralClient,
                    NativeBleUuidSource::Select,
                ),
                (
                    HandoverCapture::nfc_negotiated(select, request)?,
                    ReaderBleRole::PeripheralServer,
                    NativeBleUuidSource::Request,
                ),
            ] {
                let mut uuid = UUID;
                uuid[8] = variant;
                let carrier = NativeBleCarrier::new(true, true, &uuid, source)?;
                ReaderAcquisition::Nfc {
                    engagement: NFC_ENGAGEMENT,
                    capture,
                    transport: NfcHandoverTransport::Ble {
                        carrier: &carrier,
                        role,
                        native: BOTH,
                    },
                }
                .with_transport_plan(profile, |selection| {
                    let ReaderTransportPlan::BleGatt(plan) = selection else {
                        return Err(TestError::Plan);
                    };
                    assert_eq!(plan.service_uuid(), &uuid);
                    assert_eq!(
                        plan.context().handover().select_message(),
                        Some(select.as_slice())
                    );
                    Ok(())
                })??;
            }
        }
    }
    Ok(())
}
