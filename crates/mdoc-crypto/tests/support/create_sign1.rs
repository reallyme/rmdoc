// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "synthetic signatures serve separate test binaries"
)]
use zeroize::Zeroizing;

/// Public generator point, corresponding to the synthetic private scalar one.
pub const KEY: &[u8] = &hex_literal::hex!(
    "a4010220012158206b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
     2258204fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
);
pub fn sign(
    payload: &[u8],
    scalar: u8,
    aad: &[u8],
    attached: bool,
) -> Result<Zeroizing<Vec<u8>>, cose::CoseError> {
    let mut secret = Zeroizing::new([0; 32]);
    let last = secret.last_mut().ok_or(cose::CoseError::InvalidFormat)?;
    *last = scalar;
    let signer = Es256Signer(secret.as_slice());
    if attached {
        cose::cose_sign1_with_signer(&signer, payload, None, aad, Default::default())
    } else {
        cose::cose_sign1_detached_with_signer(&signer, payload, None, aad, Default::default())
    }
}
struct Es256Signer<'a>(&'a [u8]);
impl cose::CoseSigner for Es256Signer<'_> {
    fn algorithm(&self) -> cose::Algorithm {
        cose::Algorithm::P256
    }
    fn cose_algorithm(&self) -> Result<cose::CoseSignatureAlgorithm, cose::CoseSignerError> {
        Ok(cose::CoseSignatureAlgorithm::Es256)
    }
    fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, cose::CoseSignerError> {
        crypto_p256::sign_p256_sha256_message_low_s_der(self.0, message)
            .map(Zeroizing::new)
            .map_err(|_| cose::CoseSignerError::Backend)
    }
}

/// P-384 generator point, corresponding to the synthetic private scalar one.
pub const KEY_ES384: &[u8] = &hex_literal::hex!(
    "a401022002215830aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7
     2258303617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
);

pub fn sign_es384(payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, cose::CoseError> {
    use cose::api::contract::{
        CoseContainerPolicy, CoseContainerProfile, CoseContainerPurpose, CoseEnvelopePolicy,
    };
    use cose::containers::{
        ContainerLimits, ContainerPolicy, ContainerSignRequest, CryptoPeerKeyValidator,
        CryptoVerificationKey, OptionalKeyPolicy, PeerKeyUsage, SignatureSuite, SigningContent,
        inspect_peer_key, sign_container,
    };
    use cose::iso18013::{Iso18013SignatureAlgorithm, Iso18013SignatureCurve};

    let suite = SignatureSuite::iso(
        Iso18013SignatureAlgorithm::Es384,
        Iso18013SignatureCurve::P384,
    )?;
    let inspected = inspect_peer_key(
        KEY_ES384,
        PeerKeyUsage::Signature(suite),
        OptionalKeyPolicy::Cose,
    )?
    .validate(&CryptoPeerKeyValidator)?;
    let key = CryptoVerificationKey::new(
        suite,
        Zeroizing::new(inspected.public_view().public_material().to_vec()),
        [0; 32],
    )?;
    let wire = CoseContainerPolicy::default()
        .with_profile(CoseContainerProfile::Iso2021)
        .with_purpose(CoseContainerPurpose::DeviceAuthentication)
        .with_envelope(CoseEnvelopePolicy::Untagged);
    let signed = sign_container(
        ContainerSignRequest {
            protected_headers: b"\xa1\x01\x38\x22",
            unprotected_headers: b"\xa0",
            content: SigningContent::Detached(payload),
            external_aad: &[],
            policy: ContainerPolicy::try_from(&wire)?,
            allowed_suites: &[suite],
            limits: ContainerLimits {
                encoded_bytes: 1024,
                payload_bytes: 4096,
                external_aad_bytes: 0,
            },
        },
        &Es384Signer(key),
    )?;
    Ok(Zeroizing::new(signed.encoded().to_vec()))
}

struct Es384Signer(cose::containers::CryptoVerificationKey);
impl cose::containers::ContainerSigner for Es384Signer {
    fn verification_key(&self) -> &dyn cose::containers::VerificationKey {
        &self.0
    }
    fn input_mode(&self) -> cose::containers::SigningMode {
        cose::containers::SigningMode::Message
    }
    fn signature_encoding(&self) -> cose::containers::SignatureEncoding {
        cose::containers::SignatureEncoding::EcdsaDer
    }
    fn sign(
        &self,
        input: cose::containers::SigningInput<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, cose::CoseError> {
        let cose::containers::SigningInput::Message(message) = input else {
            return Err(cose::CoseError::InvalidFormat);
        };
        let mut secret = Zeroizing::new([0u8; 48]);
        *secret.last_mut().ok_or(cose::CoseError::InvalidFormat)? = 1;
        crypto_p384::sign_p384_der_prehash(secret.as_slice(), message)
            .map(Zeroizing::new)
            .map_err(|_| cose::containers::ContainerErrorReason::Backend.into())
    }
}
