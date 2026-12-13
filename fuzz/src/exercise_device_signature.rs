// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason};
use mdoc_core::{
    DeviceAuthenticationKind, ProximityHandoverMethod, UnverifiedProximityTranscript,
    encode_proximity_device_authentication,
};
use mdoc_crypto::{
    DetachedSign1Provider, DetachedSign1Purpose, ReallyMeCrypto, Sign1Evidence, Sign1Limits,
    Sign1Request, Sign1Suite,
};
use mdoc_verifier::{
    DeviceSignatureErrorReason, SsiMsoContentBindings, VerificationErrorReason,
    verify_ssi_device_signature,
};
use zeroize::ZeroizeOnDrop;

/// Exercise actual-source signature composition after issuer integrity/grants pass.
/// Primitive verification supplies the expected mechanism result; this checks
/// composition, owner selection, explicit denial and retained original bytes.
pub(crate) fn exercise_device_signature<T: ZeroizeOnDrop>(
    content: &SsiMsoContentBindings<'_, T>,
    flags: u8,
) -> Result<(), InvariantError> {
    let doc = content
        .authenticated_mso()
        .owner()
        .issuer()
        .input()
        .document();
    let profile = doc.response().encoding_profile();
    let raw = if flags & 16 == 0 {
        include_bytes!("../seeds/session_setup/public-raw").as_slice()
    } else {
        include_bytes!("../seeds/session_setup/raw-qr").as_slice()
    };
    let transcript =
        UnverifiedProximityTranscript::parse::<4096>(raw, ProximityHandoverMethod::Qr, profile)
            .map_err(|_| InvariantReason::InvalidSchema)?;
    let payload = encode_proximity_device_authentication::<65536>(doc, &transcript)
        .map_err(|_| InvariantReason::ProviderFailure)?;
    let suites = if flags & 32 == 0 {
        [Sign1Suite::Es256P256].as_slice()
    } else {
        &[]
    };
    let auth = doc.device_signed().authentication();
    let key = content
        .authenticated_mso()
        .mso()
        .device_key_info()
        .unverified_device_key_cbor();
    let expected = if auth.kind() != DeviceAuthenticationKind::Signature {
        Some(DeviceSignatureErrorReason::WrongMechanism)
    } else {
        ReallyMeCrypto
            .verify_detached_sign1(Sign1Request {
                encoded: auth.unverified_cose_array(),
                key_cbor: key,
                detached_payload: payload.as_encoded(),
                profile,
                purpose: DetachedSign1Purpose::DeviceAuthentication,
                allowed_suites: suites,
                limits: Sign1Limits::default(),
            })
            .err()
            .map(DeviceSignatureErrorReason::Crypto)
    };
    let result = verify_ssi_device_signature(
        &ReallyMeCrypto,
        content,
        &payload,
        suites,
        Sign1Limits::default(),
    );
    if result.as_ref().err().map(|e| e.reason())
        != expected.map(VerificationErrorReason::DeviceSignature)
    {
        return Err(InvariantReason::RejectionReason.into());
    }
    if let Ok(proof) = result {
        if !core::ptr::eq(proof.content(), content)
            || !core::ptr::eq(proof.payload(), &payload)
            || proof.signature().encoded_message() != auth.unverified_cose_array()
            || proof.signature().original_key_cbor() != key
            || proof.signature().detached_payload() != payload.as_encoded()
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let duplicate = doc
            .response()
            .document_at(0)
            .map_err(|_| InvariantReason::InvalidSchema)?
            .ok_or(InvariantReason::InvalidSchema)?;
        let wrong = encode_proximity_device_authentication::<65536>(&duplicate, &transcript)
            .map_err(|_| InvariantReason::ProviderFailure)?;
        if verify_ssi_device_signature(
            &ReallyMeCrypto,
            content,
            &wrong,
            suites,
            Sign1Limits::default(),
        )
        .err()
        .map(|e| e.reason())
            != Some(VerificationErrorReason::DeviceSignature(
                DeviceSignatureErrorReason::ContextMismatch,
            ))
        {
            return Err(InvariantReason::RejectionReason.into());
        }
    }
    Ok(())
}
