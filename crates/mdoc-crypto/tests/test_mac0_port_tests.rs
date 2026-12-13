// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! External-backend API contracts independent of software backend features.

use mdoc_crypto::{
    CryptoError, DetachedMac0Provider, Mac0ErrorReason, Mac0Evidence, Mac0Limits, Mac0Request,
    MacAlgorithm,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

struct TestHandle(Zeroizing<u64>);
impl ZeroizeOnDrop for TestHandle {}

struct TestEvidence<'a>(Mac0Request<'a>);
impl ZeroizeOnDrop for TestEvidence<'_> {}

impl Mac0Evidence for TestEvidence<'_> {
    fn algorithm(&self) -> MacAlgorithm {
        MacAlgorithm::Hmac256_256
    }
    fn protected_header_bytes(&self) -> &[u8] {
        &[0xa1, 1, 5]
    }
    fn protected_key_id(&self) -> Option<&[u8]> {
        None
    }
    fn encoded_message(&self) -> &[u8] {
        self.0.encoded
    }
    fn detached_payload(&self) -> &[u8] {
        self.0.detached_payload
    }
    fn external_aad(&self) -> &[u8] {
        self.0.external_aad
    }
}

struct TestBackend;

impl DetachedMac0Provider for TestBackend {
    type Key = TestHandle;
    type Receipt<'a> = TestEvidence<'a>;

    fn verify_detached_mac0<'a>(
        &'a self,
        key: &Self::Key,
        input: Mac0Request<'a>,
    ) -> Result<Self::Receipt<'a>, CryptoError> {
        // This test backend checks port ownership/dispatch, not MAC correctness.
        // Actual crypto and standards vectors are tested by the software suite.
        if !input
            .allowed_algorithms
            .contains(&MacAlgorithm::Hmac256_256)
        {
            return Err(Mac0ErrorReason::UnsupportedAlgorithm.into());
        }
        if *key.0 != 42 {
            return Err(Mac0ErrorReason::BackendFailure.into());
        }
        Ok(TestEvidence(input))
    }
}

#[test]
fn external_backend_can_own_opaque_keys_and_borrowed_evidence() -> Result<(), CryptoError> {
    let backend = TestBackend;
    let handle = TestHandle(Zeroizing::new(42));
    let payload = Zeroizing::new(vec![7; 16]);
    let evidence = backend.verify_detached_mac0(
        &handle,
        Mac0Request {
            profile: mdoc_core::IsoEncodingProfile::Edition2Draft,
            encoded: b"test backend message",
            detached_payload: &payload,
            external_aad: b"context",
            allowed_algorithms: &[MacAlgorithm::Hmac256_256],
            limits: Mac0Limits::default(),
        },
    )?;
    assert_eq!(evidence.detached_payload().as_ptr(), payload.as_ptr());
    assert_eq!(evidence.external_aad(), b"context");
    assert_eq!(evidence.algorithm().cose_id(), 5);
    Ok(())
}

#[test]
fn validated_limits_retain_each_explicit_configuration() -> Result<(), CryptoError> {
    let limits = Mac0Limits::new(100, 20, 0)?;
    assert_eq!(limits.encoded_bytes(), 100);
    assert_eq!(limits.payload_bytes(), 20);
    assert_eq!(limits.aad_bytes(), 0);
    Ok(())
}
