// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ISO BLE parameter policy, independent characteristic and HKDF known answers.
mod ble_support;
mod support;
use ble_support::{UUID_A, UUID_B, with_context};
use mdoc_core::{IsoEncodingProfile, ProximityHandoverMethod};
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, HkdfInput, HkdfSha256Provider, ReallyMeCrypto, SecretBytes,
};
use mdoc_proximity::{
    BleErrorReason, BleGattReaderPlan, BleIdentifier, NativeBleCapabilities, NativeBleCarrier,
    NativeBleUuidSource, ReaderBleRole,
};
use secrecy::ExposeSecret;
use support::TestError;
static_assertions::assert_impl_all!(BleIdentifier:zeroize::ZeroizeOnDrop);
static_assertions::assert_not_impl_any!(BleIdentifier:Clone,Copy,core::fmt::Display);
const BOTH: NativeBleCapabilities = NativeBleCapabilities::new(true, true);

#[test]
fn acquisition_objects_cannot_be_replaced_by_equal_bytes_or_the_wrong_capture_method()
-> Result<(), TestError> {
    with_context(
        IsoEncodingProfile::Iso2021,
        ProximityHandoverMethod::Qr,
        false,
        |context| {
            with_context(
                IsoEncodingProfile::Iso2021,
                ProximityHandoverMethod::Qr,
                false,
                |other| {
                    let methods = other
                        .engagement()
                        .retrieval_methods()
                        .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
                    let method = methods
                        .methods()?
                        .next()
                        .ok_or(CryptoErrorReason::InvalidProviderOutput)??;
                    assert_eq!(
                        BleGattReaderPlan::from_qr(
                            context,
                            &method,
                            ReaderBleRole::CentralClient,
                            BOTH
                        )
                        .err()
                        .map(|e| e.reason()),
                        Some(BleErrorReason::AcquisitionMismatch)
                    );
                    Ok(())
                },
            )?;
            let carrier = NativeBleCarrier::new(true, true, &UUID_A, NativeBleUuidSource::Select)?;
            assert_eq!(
                BleGattReaderPlan::from_native_handover(
                    context,
                    &carrier,
                    ReaderBleRole::CentralClient,
                    BOTH
                )
                .err()
                .map(|e| e.reason()),
                Some(BleErrorReason::AcquisitionMismatch)
            );
            Ok(())
        },
    )?;
    support::with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let context = transcript.context();
        let methods = context
            .engagement()
            .retrieval_methods()
            .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
        let method = methods
            .methods()?
            .next()
            .ok_or(CryptoErrorReason::InvalidProviderOutput)??;
        assert_eq!(
            BleGattReaderPlan::from_qr(context, &method, ReaderBleRole::CentralClient, BOTH)
                .err()
                .map(|e| e.reason()),
            Some(BleErrorReason::UnsupportedMethod)
        );
        Ok(())
    })
}

#[test]
fn actual_qr_selection_binds_opposite_roles_and_exact_characteristics() -> Result<(), TestError> {
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        with_context(profile, ProximityHandoverMethod::Qr, false, |context| {
            let methods = context
                .engagement()
                .retrieval_methods()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)?;
            let method = methods
                .methods()?
                .next()
                .ok_or(CryptoErrorReason::InvalidProviderOutput)??;
            let client =
                BleGattReaderPlan::from_qr(context, &method, ReaderBleRole::CentralClient, BOTH)?;
            let server = BleGattReaderPlan::from_qr(
                context,
                &method,
                ReaderBleRole::PeripheralServer,
                BOTH,
            )?;
            assert!(core::ptr::eq(client.context(), context));
            assert!(core::ptr::eq(
                client
                    .qr_method()
                    .ok_or(CryptoErrorReason::InvalidProviderOutput)?,
                &method
            ));
            assert_eq!(client.service_uuid(), &UUID_A);
            assert_eq!(server.service_uuid(), &UUID_B);
            assert_eq!(
                client.state_characteristic(),
                hex_literal::hex!("00000001a12348ce896b4c76973373e6")
            );
            assert_eq!(
                client.outgoing_characteristic(),
                hex_literal::hex!("00000002a12348ce896b4c76973373e6")
            );
            assert_eq!(
                client.incoming_characteristic(),
                hex_literal::hex!("00000003a12348ce896b4c76973373e6")
            );
            assert_eq!(
                server.state_characteristic(),
                hex_literal::hex!("00000005a12348ce896b4c76973373e6")
            );
            assert_eq!(
                server.outgoing_characteristic(),
                hex_literal::hex!("00000007a12348ce896b4c76973373e6")
            );
            assert_eq!(
                server.incoming_characteristic(),
                hex_literal::hex!("00000006a12348ce896b4c76973373e6")
            );
            assert_eq!(
                server.ident_characteristic(),
                Some(hex_literal::hex!("00000008a12348ce896b4c76973373e6"))
            );
            assert_eq!(client.ident_characteristic(), None);
            assert_eq!(
                client
                    .derive_ident(&ReallyMeCrypto)
                    .err()
                    .map(|e| e.reason()),
                Some(BleErrorReason::IdentNotRequired)
            );
            assert_eq!(format!("{server:?}"), "BleGattReaderPlan(REDACTED)");
            assert_eq!(
                BleGattReaderPlan::from_qr(
                    context,
                    &method,
                    ReaderBleRole::CentralClient,
                    NativeBleCapabilities::new(false, true)
                )
                .err()
                .map(|e| e.reason()),
                Some(BleErrorReason::NativeRole)
            );
            assert_eq!(
                BleGattReaderPlan::from_qr(
                    context,
                    &method,
                    ReaderBleRole::PeripheralServer,
                    NativeBleCapabilities::new(true, false)
                )
                .err()
                .map(|e| e.reason()),
                Some(BleErrorReason::NativeRole)
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn static_and_negotiated_native_uuid_origins_follow_selected_reader_role() -> Result<(), TestError>
{
    for method in [
        ProximityHandoverMethod::NfcStatic,
        ProximityHandoverMethod::NfcNegotiated,
    ] {
        for role in [
            ReaderBleRole::CentralClient,
            ReaderBleRole::PeripheralServer,
        ] {
            with_context(IsoEncodingProfile::Iso2021, method, false, |context| {
                let expected = if method == ProximityHandoverMethod::NfcNegotiated
                    && role == ReaderBleRole::PeripheralServer
                {
                    NativeBleUuidSource::Request
                } else {
                    NativeBleUuidSource::Select
                };
                for source in [NativeBleUuidSource::Select, NativeBleUuidSource::Request] {
                    let carrier = NativeBleCarrier::new(true, true, &UUID_A, source)?;
                    let result =
                        BleGattReaderPlan::from_native_handover(context, &carrier, role, BOTH);
                    if source == expected {
                        let plan = result?;
                        assert_eq!(plan.service_uuid(), &UUID_A);
                        assert!(plan.qr_method().is_none());
                        assert!(core::ptr::eq(
                            plan.native_carrier()
                                .ok_or(CryptoErrorReason::InvalidProviderOutput)?,
                            &carrier
                        ));
                    } else {
                        assert_eq!(
                            result.err().map(|e| e.reason()),
                            Some(BleErrorReason::UuidSource)
                        );
                    }
                }
                let absent = NativeBleCarrier::new(
                    role != ReaderBleRole::CentralClient,
                    role != ReaderBleRole::PeripheralServer,
                    &UUID_A,
                    expected,
                )?;
                assert_eq!(
                    BleGattReaderPlan::from_native_handover(context, &absent, role, BOTH)
                        .err()
                        .map(|e| e.reason()),
                    Some(BleErrorReason::PeerRole)
                );
                Ok(())
            })?;
        }
    }
    assert_eq!(
        NativeBleCarrier::new(false, false, &UUID_A, NativeBleUuidSource::Select)
            .err()
            .map(|e| e.reason()),
        Some(BleErrorReason::PeerRole)
    );
    assert_eq!(
        NativeBleCarrier::new(true, true, &[0; 16], NativeBleUuidSource::Select)
            .err()
            .map(|e| e.reason()),
        Some(BleErrorReason::ServiceUuid)
    );
    Ok(())
}

struct InspectHkdf<'a>(&'a [u8]);
impl HkdfSha256Provider for InspectHkdf<'_> {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        input: &HkdfInput,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        assert_eq!(N, 16);
        assert_eq!(input.expose_secret(), self.0);
        assert_eq!(salt, None);
        assert_eq!(info, b"BLEIdent");
        ReallyMeCrypto.derive_hkdf_sha256(input, salt, info)
    }
}
struct FailedHkdf;
impl HkdfSha256Provider for FailedHkdf {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        _: &HkdfInput,
        _: Option<&[u8]>,
        _: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        Err(CryptoErrorReason::KeyDerivationFailed.into())
    }
}

#[test]
fn ident_known_answers_bind_exact_device_wrapper_and_shared_provider_contract()
-> Result<(), TestError> {
    for wide in [false, true] {
        with_context(
            IsoEncodingProfile::Iso2021,
            ProximityHandoverMethod::NfcStatic,
            wide,
            |context| {
                let carrier =
                    NativeBleCarrier::new(true, true, &UUID_A, NativeBleUuidSource::Select)?;
                let plan = BleGattReaderPlan::from_native_handover(
                    context,
                    &carrier,
                    ReaderBleRole::PeripheralServer,
                    BOTH,
                )?;
                let expected = if wide {
                    hex_literal::hex!("41e60e810e3e9b9dd5abf7561da95a74")
                } else {
                    hex_literal::hex!("2ddf588dfd3c4749a1bec5dd61ae036a")
                };
                let ident = plan.derive_ident(&InspectHkdf(
                    context
                        .engagement()
                        .security()
                        .e_device_key_bytes()
                        .as_encoded(),
                ))?;
                assert_eq!(ident.as_bytes(), expected);
                assert_eq!(format!("{ident:?}"), "BleIdentifier(REDACTED)");
                assert_eq!(
                    plan.derive_ident(&FailedHkdf).err().map(|e| e.reason()),
                    Some(BleErrorReason::Crypto(
                        CryptoErrorReason::KeyDerivationFailed.into()
                    ))
                );
                Ok(())
            },
        )?;
    }
    Ok(())
}
