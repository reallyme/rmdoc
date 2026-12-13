// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_device_mac_profile::DeviceMacEncoding;
use crate::{DeviceMacErrorReason as Reason, SsiMsoContentBindings, VerificationError};
use cose::containers::{
    AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, CryptoAgreementKeyProvider,
    OptionalKeyPolicy, PeerCurve,
};
use mdoc_crypto::{
    DetachedMac0Provider, DigestAlgorithm, HkdfSha256Provider, MAC256_KEY_BYTES, Mac0Evidence,
    Mac0Limits, Mac0Request, Mac256Key, MacAlgorithm, P256_SCALAR_BYTES, P256AgreementKey,
    P256AgreementPublicKey, P256KeyAgreementProvider, SHA256_DIGEST_BYTES, Sha2DigestProvider,
};
use secrecy::ExposeSecret;
use zeroize::ZeroizeOnDrop;

const ISO_MAC_ALGORITHMS: &[MacAlgorithm] = &[MacAlgorithm::Hmac256_256];
const MAC_KEY_LABEL: &[u8] = b"EMacKey";

pub(crate) fn derive_mac_key<P, T>(
    provider: &P,
    reader_key: &P::KeyPair,
    content: &SsiMsoContentBindings<'_, T>,
    engagement_key: &[u8],
    transcript_reader_key: &[u8],
    tagged_transcript: &[u8],
) -> Result<Mac256Key, VerificationError>
where
    P: P256KeyAgreementProvider + Sha2DigestProvider + HkdfSha256Provider,
    T: ZeroizeOnDrop,
{
    agreement_key(engagement_key, AgreementEc2EncodingPolicy::FullOrCompressed)?;
    let advertised_reader_key = agreement_key(
        transcript_reader_key,
        AgreementEc2EncodingPolicy::FullCoordinatesOnly,
    )?;
    if reader_key.public_key().as_sec1_uncompressed() != advertised_reader_key.public_material() {
        return Err(Reason::ReaderKeyMismatch.into());
    }
    let device_key = content
        .authenticated_mso()
        .mso()
        .device_key_info()
        .unverified_device_key_cbor();
    let device_key = agreement_key(device_key, AgreementEc2EncodingPolicy::FullOrCompressed)?;
    let device_key = provider
        .parse_public_key(device_key.public_material())
        .map_err(Reason::Crypto)?;
    // ISO/IEC 18013-5:2021 9.1.3.5 uses the authentication key in the MSO
    // with EReaderKey. Session-encryption ECDH uses a different device key.
    let secret = provider
        .derive_shared_secret(reader_key, &device_key)
        .map_err(Reason::Crypto)?;
    if secret.expose_secret().len() != P256_SCALAR_BYTES {
        return Err(Reason::ProviderContract.into());
    }
    let salt = provider
        .digest(DigestAlgorithm::Sha256, tagged_transcript)
        .map_err(Reason::Crypto)?;
    if salt.algorithm() != DigestAlgorithm::Sha256 || salt.as_bytes().len() != SHA256_DIGEST_BYTES {
        return Err(Reason::ProviderContract.into());
    }
    let material = provider
        .derive_hkdf_sha256::<MAC256_KEY_BYTES>(&secret, Some(salt.as_bytes()), MAC_KEY_LABEL)
        .map_err(Reason::Crypto)?;
    Mac256Key::from_derived(material).map_err(|error| Reason::Crypto(error).into())
}

pub(crate) fn verify_mac<'a, P: DetachedMac0Provider<Key = Mac256Key>>(
    provider: &'a P,
    key: &Mac256Key,
    input: DeviceMacEncoding<'a>,
    payload: &'a [u8],
) -> Result<P::Receipt<'a>, VerificationError> {
    let encoded = input.encoded();
    let protected = input.protected();
    let evidence = provider
        .verify_detached_mac0(
            key,
            Mac0Request {
                profile: input.profile(),
                encoded,
                detached_payload: payload,
                external_aad: &[],
                allowed_algorithms: ISO_MAC_ALGORITHMS,
                limits: Mac0Limits::default(),
            },
        )
        .map_err(Reason::Crypto)?;
    if evidence.algorithm() != MacAlgorithm::Hmac256_256
        || evidence.encoded_message() != encoded
        || evidence.protected_header_bytes() != protected
        || evidence.detached_payload() != payload
        || !evidence.external_aad().is_empty()
    {
        return Err(Reason::ProviderContract.into());
    }
    Ok(evidence)
}

fn agreement_key(key: &[u8], encoding: AgreementEc2EncodingPolicy) -> Result<AgreementKey, Reason> {
    AgreementKey::from_slice(
        key,
        AgreementKeyPolicy {
            allowed_curves: &[PeerCurve::P256],
            optional_parameters: OptionalKeyPolicy::IsoPeer,
            ec2_encoding: encoding,
        },
        &CryptoAgreementKeyProvider,
    )
    .map_err(|_| Reason::AgreementKeyRejected)
}

// Repository unit tests need private items; the published package omits tests.
#[cfg(test)]
#[path = "../tests/support/test_device_mac_profile.rs"]
mod test_device_mac_profile;
