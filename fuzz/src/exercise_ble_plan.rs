// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_core::{
    HandoverCapture, IsoEncodingProfile, ProximityHandoverMethod, RetrievalOptions,
    UnverifiedDeviceEngagement, match_proximity_engagement,
};
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, HkdfInput, HkdfSha256Provider, MAX_HKDF_INPUT_BYTES,
    ReallyMeCrypto, SecretBytes,
};
use mdoc_proximity::{
    BleGattReaderPlan, NativeBleCapabilities, NativeBleCarrier, NativeBleUuidSource, ReaderBleRole,
};
use secrecy::ExposeSecret;

struct Inspect<'a>(&'a [u8]);
impl HkdfSha256Provider for Inspect<'_> {
    fn derive_hkdf_sha256<const N: usize>(
        &self,
        input: &HkdfInput,
        salt: Option<&[u8]>,
        info: &[u8],
    ) -> Result<SecretBytes<N>, CryptoError> {
        if N != 16 || input.expose_secret() != self.0 || salt.is_some() || info != b"BLEIdent" {
            return Err(CryptoErrorReason::InvalidProviderOutput.into());
        }
        ReallyMeCrypto.derive_hkdf_sha256(input, salt, info)
    }
}
fn check(
    plan: &BleGattReaderPlan<'_>,
    role: ReaderBleRole,
    uuid: &[u8; 16],
) -> Result<(), InvariantError> {
    if plan.role() != role || plan.service_uuid() != uuid {
        return Err(InvariantReason::BytePreservation.into());
    }
    let (state, outgoing, incoming) = match role {
        ReaderBleRole::CentralClient => (1, 2, 3),
        ReaderBleRole::PeripheralServer => (5, 7, 6),
    };
    if plan.state_characteristic().get(3) != Some(&state)
        || plan.outgoing_characteristic().get(3) != Some(&outgoing)
        || plan.incoming_characteristic().get(3) != Some(&incoming)
    {
        return Err(InvariantReason::BytePreservation.into());
    }
    if role == ReaderBleRole::PeripheralServer {
        let input = plan
            .context()
            .engagement()
            .security()
            .e_device_key_bytes()
            .as_encoded();
        let ident = plan.derive_ident(&Inspect(input));
        if ident.is_ok() != (input.len() <= MAX_HKDF_INPUT_BYTES) {
            return Err(InvariantReason::ProviderFailure.into());
        }
        if let Ok(ident) = ident
            && ident.as_bytes().len() != 16
        {
            return Err(InvariantReason::ByteLimit.into());
        }
        if plan.ident_characteristic().and_then(|u| u.get(3).copied()) != Some(8) {
            return Err(InvariantReason::BytePreservation.into());
        }
    } else if plan.ident_characteristic().is_some() || plan.derive_ident(&ReallyMeCrypto).is_ok() {
        return Err(InvariantReason::RejectionReason.into());
    }
    Ok(())
}
/// Exercise actual engagement/method association, native roles and BLE Ident inputs.
/// # Errors
/// Returns fixed role/source/UUID/provider or acquisition-preservation failures.
pub fn exercise_ble_plan(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES || input.len() < 20 {
        return Ok(());
    }
    let profile = if input.first().copied().unwrap_or(0) & 1 == 0 {
        IsoEncodingProfile::Iso2021
    } else {
        IsoEncodingProfile::Edition2Draft
    };
    let method = match input.get(1).copied().unwrap_or(0) % 3 {
        0 => ProximityHandoverMethod::Qr,
        1 => ProximityHandoverMethod::NfcStatic,
        _ => ProximityHandoverMethod::NfcNegotiated,
    };
    let flags = input.get(2).copied().unwrap_or(0);
    let role = if flags & 1 == 0 {
        ReaderBleRole::CentralClient
    } else {
        ReaderBleRole::PeripheralServer
    };
    let native = NativeBleCapabilities::new(flags & 2 != 0, flags & 4 != 0);
    let native_ok = match role {
        ReaderBleRole::CentralClient => flags & 2 != 0,
        ReaderBleRole::PeripheralServer => flags & 4 != 0,
    };
    let uuid = <&[u8; 16]>::try_from(input.get(4..20).ok_or(InvariantReason::InvalidSchema)?)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let body = input.get(20..).ok_or(InvariantReason::InvalidSchema)?;
    let Ok(root) = UnverifiedDeviceEngagement::parse::<4096>(body, profile) else {
        return Ok(());
    };
    let capture = match method {
        ProximityHandoverMethod::Qr => HandoverCapture::qr(),
        ProximityHandoverMethod::NfcStatic => HandoverCapture::nfc_static(b"synthetic-select")
            .map_err(|_| InvariantReason::InvalidSchema)?,
        ProximityHandoverMethod::NfcNegotiated => {
            HandoverCapture::nfc_negotiated(b"synthetic-select", b"synthetic-request")
                .map_err(|_| InvariantReason::InvalidSchema)?
        }
    };
    let handover = capture
        .encode::<1024>()
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let handover = handover
        .view(profile)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let Ok(context) = match_proximity_engagement(&root, &capture, &handover) else {
        return Ok(());
    };
    if method == ProximityHandoverMethod::Qr {
        let methods = root
            .retrieval_methods()
            .ok_or(InvariantReason::InvalidSchema)?;
        for item in methods
            .methods()
            .map_err(|_| InvariantReason::InvalidSchema)?
        {
            let item = item.map_err(|_| InvariantReason::InvalidSchema)?;
            let expected = match item.options() {
                RetrievalOptions::Ble(options) => match role {
                    ReaderBleRole::CentralClient => options.peripheral_server_uuid(),
                    ReaderBleRole::PeripheralServer => options.central_client_uuid(),
                },
                _ => None,
            };
            let actual = BleGattReaderPlan::from_qr(&context, &item, role, native);
            if actual.is_ok() != (native_ok && expected.is_some()) {
                return Err(InvariantReason::RejectionReason.into());
            }
            if let Ok(actual) = actual {
                check(
                    &actual,
                    role,
                    expected.ok_or(InvariantReason::InvalidSchema)?,
                )?;
            }
        }
    } else {
        let source = if input.get(3).copied().unwrap_or(0) & 1 == 0 {
            NativeBleUuidSource::Select
        } else {
            NativeBleUuidSource::Request
        };
        let peer_peripheral = flags & 8 != 0;
        let peer_central = flags & 16 != 0;
        let carrier = NativeBleCarrier::new(peer_peripheral, peer_central, uuid, source);
        if carrier.is_ok() != ((peer_peripheral || peer_central) && uuid != &[0; 16]) {
            return Err(InvariantReason::RejectionReason.into());
        }
        let Ok(carrier) = carrier else {
            return Ok(());
        };
        let source_ok = source
            == if method == ProximityHandoverMethod::NfcNegotiated
                && role == ReaderBleRole::PeripheralServer
            {
                NativeBleUuidSource::Request
            } else {
                NativeBleUuidSource::Select
            };
        let peer_ok = match role {
            ReaderBleRole::CentralClient => peer_peripheral,
            ReaderBleRole::PeripheralServer => peer_central,
        };
        let actual = BleGattReaderPlan::from_native_handover(&context, &carrier, role, native);
        if actual.is_ok() != (native_ok && peer_ok && source_ok) {
            return Err(InvariantReason::RejectionReason.into());
        }
        if let Ok(actual) = actual {
            check(&actual, role, uuid)?;
        }
    }
    Ok(())
}
